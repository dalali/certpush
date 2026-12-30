// Package caddy installs a data-plane certificate using Caddy's Admin API
// and the standard tls.certificates.load_pem module. The site and its HTTPS
// listener must already be configured. Reserve a unique certpush-* tag per
// managed certificate; the tag identifies the entry certpush may replace.
//
// Caddy reloads the updated live config without restarting the process. The
// certificate stays across reloads that retain its entry, not across /load or
// Caddyfile reloads that replace the config and omit it. API changes do not
// rewrite the original config file. The private key is inline in the live
// config (readable by privileged Admin API clients) and in the default
// autosave JSON. Protect both. A restart can use "caddy run --resume" when
// autosave is enabled and succeeds.
//
// See https://caddyserver.com/docs/api and
// https://github.com/caddyserver/caddy/blob/v2.11.2/modules/caddytls/pemloader.go.
package caddy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
)

const (
	tlsPath   = "/config/apps/tls"
	certsPath = tlsPath + "/certificates"
	pemPath   = certsPath + "/load_pem"
)

// Config holds the Admin API URL, the gateway's listener, and a reserved tag.
type Config struct {
	BaseURL    string       // HTTPS admin URL, or HTTP for a loopback admin listener.
	VerifyAddr string       // Site TLS listener (host:port).
	Tag        string       // Unique certpush-* tag reserved for this certificate.
	HTTPClient *http.Client // Optional HTTPS client, e.g. for remote-admin mTLS.
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_CADDY_URL", "CERTPUSH_CADDY_VERIFY_ADDR", "CERTPUSH_CADDY_TAG"}

// ConfigFromEnv reads the CERTPUSH_CADDY_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("caddy", "CADDY")
	cfg := Config{BaseURL: r.Str("URL", true), VerifyAddr: r.Str("VERIFY_ADDR", true), Tag: r.Str("TAG", true)}
	return cfg, r.Err()
}

// Device represents a configured Caddy listener and a managed PEM entry.
type Device struct {
	base       *url.URL
	verifyAddr string
	tag        string
	client     *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

var (
	tagPattern  = regexp.MustCompile("^certpush-[a-zA-Z0-9_-]{1,80}$")
	etagPattern = regexp.MustCompile(`^"/config/apps/tls [0-9a-f]{16}"$`)
)

// New returns a Caddy device.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.RawFragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("caddy: Admin API URL must be an HTTP(S) origin without credentials, path, query, or fragment")
	}
	if !tagPattern.MatchString(cfg.Tag) {
		return nil, errors.New("caddy: tag must start with certpush- followed by an identifier of letters, digits, underscores or hyphens")
	}
	host, port, err := net.SplitHostPort(cfg.VerifyAddr)
	n, portErr := strconv.Atoi(port)
	if err != nil || host == "" || strings.ContainsAny(host, "/\\?#@ \t\r\n") || portErr != nil || n < 1 || n > 65535 {
		return nil, errors.New("caddy: verification address must be host:port")
	}

	client := cfg.HTTPClient
	if u.Scheme == "http" {
		addr, _ := netip.ParseAddr(u.Hostname())
		localhost := strings.EqualFold(u.Hostname(), "localhost")
		if !localhost && !addr.Unmap().IsLoopback() {
			return nil, errors.New("caddy: plaintext Admin API is permitted only on loopback")
		}
		if client != nil {
			return nil, errors.New("caddy: a custom Admin API client requires HTTPS")
		}
		// Bypass both proxies and DNS for plaintext. Keep the URL host in
		// the HTTP request: Caddy checks the Host header of its local API.
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		client = &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _ string, dest string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(dest)
				if err != nil {
					return nil, err
				}
				if !localhost {
					return dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), port))
				}
				conn, firstErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
				if firstErr == nil {
					return conn, nil
				}
				return dialer.DialContext(ctx, "tcp", net.JoinHostPort("::1", port))
			},
		}}
	} else if client == nil {
		client = &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}}
	}
	safe := *client
	safe.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Device{base: u, verifyAddr: cfg.VerifyAddr, tag: cfg.Tag, client: &safe}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "caddy" }

// Address returns the TLS verification listener, not the Admin API address.
func (d *Device) Address() string { return d.verifyAddr }

type pemEntry struct {
	Certificate string   `json:"certificate"`
	Key         string   `json:"key"`
	Tags        []string `json:"tags"`
}

type object map[string]json.RawMessage

// Install creates or replaces one reserved PEM entry, preserving other
// configuration. For concurrency, GET the TLS app and perform the
// narrowest possible mutation with its ETag. Caddy checks If-Match and applies
// the write under the same lock: https://caddyserver.com/docs/api#concurrent-config-changes.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	full := cert.FullChain()
	if _, err := tls.X509KeyPair(full, cert.KeyPEM); err != nil {
		return errors.New("caddy: a valid TLS certificate and matching private key are required")
	}
	data, etag, err := d.api(ctx, http.MethodGet, tlsPath, "", nil)
	if err != nil {
		return err
	}
	if !etagPattern.MatchString(etag) {
		return errors.New("caddy: no usable TLS config ETag; refusing an unguarded write")
	}
	entry := pemEntry{Certificate: string(full), Key: string(cert.KeyPEM), Tags: []string{d.tag}}
	path, method, body, err := update(data, entry)
	if err != nil {
		return err
	}
	_, _, err = d.api(ctx, method, path, etag, body)
	return err
}

func update(data []byte, entry pemEntry) (string, string, any, error) {
	// PUT creates missing fields without overwriting an existing field;
	// POST to an existing array appends; PATCH replaces one array element.
	// https://caddyserver.com/docs/api#post-configpath
	initial := map[string]any{"load_pem": []pemEntry{entry}}
	// GET of a missing terminal key returns null in Caddy. The strictly
	// creating PUT also refuses an existing key whose value happens to be null.
	// https://github.com/caddyserver/caddy/blob/v2.11.2/admin.go
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return tlsPath, http.MethodPut, map[string]any{"certificates": initial}, nil
	}
	var tlsApp object
	if err := decodeObject(data, &tlsApp); err != nil {
		return "", "", nil, err
	}
	raw, exists := tlsApp["certificates"]
	if !exists {
		return certsPath, http.MethodPut, initial, nil
	}
	var certs object
	if err := decodeObject(raw, &certs); err != nil {
		return "", "", nil, err
	}
	raw, exists = certs["load_pem"]
	if !exists {
		return pemPath, http.MethodPut, []pemEntry{entry}, nil
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil || list == nil {
		return "", "", nil, errors.New("caddy: unexpected load_pem array; refusing a write")
	}
	at := -1
	var owned object
	for i, raw := range list {
		var record object
		if err := decodeObject(raw, &record); err != nil {
			return "", "", nil, err
		}
		var tags []string
		if raw, ok := record["tags"]; ok && json.Unmarshal(raw, &tags) != nil {
			return "", "", nil, errors.New("caddy: unexpected load_pem tags; refusing a write")
		}
		if !slices.Contains(tags, entry.Tags[0]) {
			continue
		}
		if at != -1 {
			return "", "", nil, errors.New("caddy: managed tag appears on multiple PEM entries; refusing a write")
		}
		for _, tag := range tags {
			if tag != entry.Tags[0] && strings.HasPrefix(tag, "certpush-") {
				return "", "", nil, errors.New("caddy: managed PEM entry has another certpush tag; refusing a write")
			}
		}
		at, owned = i, record
	}
	if at == -1 {
		return pemPath, http.MethodPost, entry, nil
	}
	// Retain the selected entry's tags and any other metadata.
	owned["certificate"], _ = json.Marshal(entry.Certificate)
	owned["key"], _ = json.Marshal(entry.Key)
	return pemPath + "/" + strconv.Itoa(at), http.MethodPatch, owned, nil
}

func decodeObject(raw []byte, out *object) error {
	if json.Unmarshal(raw, out) != nil || *out == nil {
		return errors.New("caddy: unexpected config object; refusing a write")
	}
	return nil
}

func (d *Device) api(ctx context.Context, method, path, etag string, payload any) ([]byte, string, error) {
	var b []byte
	if payload != nil {
		var err error
		b, err = json.Marshal(payload)
		if err != nil {
			return nil, "", errors.New("caddy: cannot encode request")
		}
	}
	u := *d.base
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(b))
	if err != nil {
		return nil, "", errors.New("caddy: cannot build Admin API request")
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("If-Match", etag)
		return nil, "", d.writeConfig(ctx, req)
	}
	res, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		return nil, "", fmt.Errorf("caddy: Admin API %s request failed", method)
	}
	defer res.Body.Close()
	// Admin API errors may contain config or PEM material. Never echo bodies.
	if res.StatusCode == http.StatusPreconditionFailed {
		return nil, "", errors.New("caddy: config changed since it was read; run again against the new config")
	}
	if res.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("caddy: Admin API %s returned HTTP %d", method, res.StatusCode)
	}
	if method != http.MethodGet {
		return nil, "", nil
	}
	const maxConfig = 8 << 20
	resp, err := io.ReadAll(io.LimitReader(res.Body, maxConfig+1))
	if err != nil || len(resp) > maxConfig {
		return nil, "", errors.New("caddy: cannot read Admin API config response")
	}
	return resp, res.Header.Get("ETag"), nil
}
