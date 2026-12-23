// Package vyos installs the certificate of VyOS's own HTTPS service (the web
// API) through that API: the certificate and key go into the PKI tree, the
// HTTPS service is pointed at them, and the configuration is saved.
//
// API: https://docs.vyos.io/en/rolling/automation/vyos-api.html
// HTTPS service: https://docs.vyos.io/en/latest/configuration/service/https.html
// PKI: https://docs.vyos.io/en/latest/configuration/pki/index.html
package vyos

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one VyOS router.
type Config struct {
	// BaseURL is the HTTPS API, for example https://router.lan.
	BaseURL string
	// APIKey is a key from "service https api keys".
	APIKey string
	// Name is the PKI entry certpush keeps (default certpush); the
	// intermediate goes in the CA entry <Name>-ca.
	Name string
	// Insecure turns off checking who the router is (it is still HTTPS), for
	// the first run while VyOS serves its own self-signed certificate. Only
	// on a trusted private network.
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_VYOS_URL", "CERTPUSH_VYOS_API_KEY", "CERTPUSH_VYOS_NAME (optional, default certpush)",
	"CERTPUSH_VYOS_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_VYOS_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("vyos", "VYOS")
	c := Config{BaseURL: r.Str("URL", true), APIKey: r.Str("API_KEY", true), Name: r.Str("NAME", false), Insecure: r.Bool("INSECURE", false)}
	return c, r.Err()
}

// Device is one VyOS router.
type Device struct {
	cfg     Config
	base    string
	address string
	client  *http.Client
	// verifyWait is how long a dropped reply waits for the new certificate.
	verifyWait time.Duration
}

var _ certpush.Uploader = (*Device)(nil)

var pkiName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,58}$`)

// New checks the settings.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("vyos: CERTPUSH_VYOS_URL must be the HTTPS API, like https://router.lan, with no path or credentials")
	}
	if cfg.APIKey == "" || strings.ContainsAny(cfg.APIKey, "\r\n") {
		return nil, errors.New("vyos: an API key is required")
	}
	if cfg.Name == "" {
		cfg.Name = "certpush"
	}
	if !pkiName.MatchString(cfg.Name) {
		return nil, errors.New("vyos: the PKI name may hold only letters, digits, - and _")
	}
	c := cfg.HTTPClient
	if c == nil {
		c = httpx.Client(cfg.Insecure)
	}
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if client.Timeout == 0 {
		client.Timeout = 60 * time.Second
	}
	return &Device{cfg: cfg, base: "https://" + u.Host, address: httpx.HostPort(u, "443"), client: &client, verifyWait: 60 * time.Second}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "vyos" }

// Address implements certpush.Device: the HTTPS service whose certificate
// this replaces.
func (d *Device) Address() string { return d.address }

type command struct {
	Op   string   `json:"op"`
	Path []string `json:"path,omitempty"`
}

type reply struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Error   *string         `json:"error"`
}

var errDropped = errors.New("the connection closed before VyOS replied")

// post sends one API call. secrets are never shown in an error, even when
// VyOS repeats a command back in its error text.
func (d *Device) post(ctx context.Context, endpoint string, data any, secrets ...string) (reply, error) {
	var r reply
	raw, err := json.Marshal(data)
	if err != nil {
		return r, fmt.Errorf("vyos: %s: encode: %w", endpoint, err)
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("data", string(raw))
	_ = mw.WriteField("key", d.cfg.APIKey)
	if err := mw.Close(); err != nil {
		return r, fmt.Errorf("vyos: %s: encode: %w", endpoint, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base+endpoint, &body)
	if err != nil {
		return r, fmt.Errorf("vyos: %s: %w", endpoint, err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		if httpx.ConnectionDropped(err) {
			return r, errDropped
		}
		return r, fmt.Errorf("vyos: %s: HTTPS request failed: %s", endpoint, scrub(err.Error(), append(secrets, d.cfg.APIKey)...))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		if httpx.ConnectionDropped(err) {
			return r, errDropped
		}
		return r, fmt.Errorf("vyos: %s: read the reply: %w", endpoint, err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return r, fmt.Errorf("vyos: %s: the API key was refused (HTTP %d)", endpoint, resp.StatusCode)
	}
	if json.Unmarshal(b, &r) != nil {
		return r, fmt.Errorf("vyos: %s: HTTP %d with a reply that isn't the VyOS API's", endpoint, resp.StatusCode)
	}
	if !r.Success {
		msg := "no reason given"
		if r.Error != nil && *r.Error != "" {
			msg = scrub(*r.Error, append(secrets, d.cfg.APIKey)...)
		}
		return r, fmt.Errorf("vyos: %s: VyOS refused it: %s", endpoint, msg)
	}
	return r, nil
}

// scrub drops text that would show a secret, and keeps errors short.
func scrub(s string, secrets ...string) string {
	for _, v := range secrets {
		if v != "" && strings.Contains(s, v) {
			return "(the reason repeats secret material, so it isn't shown)"
		}
	}
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return strings.TrimSpace(s)
}

// body returns a PEM block's base64 on one line, as VyOS's PKI takes it.
func body(der []byte) string { return base64.StdEncoding.EncodeToString(der) }

// Install puts the certificate in PKI, points the HTTPS service at it and
// saves. VyOS restarts its HTTPS server when the certificate changes, so the
// reply to the change can be lost: then the change counts only once the
// router serves the new certificate.
func (d *Device) Install(ctx context.Context, c certpush.Certificate) error {
	pair, err := tls.X509KeyPair(c.FullChain(), c.KeyPEM)
	if err != nil {
		return errors.New("vyos: the certificate and private key don't form a valid pair")
	}
	if len(pair.Certificate) > 2 {
		return fmt.Errorf("vyos: the chain has %d intermediates; VyOS's HTTPS service appends one CA certificate, so use a chain with one intermediate", len(pair.Certificate)-1)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return errors.New("vyos: the private key can't be stored as PKCS #8")
	}
	keyB64 := body(keyDER)
	// Check the key and the API before any private material is sent.
	if _, err := d.post(ctx, "/retrieve", command{Op: "showConfig", Path: []string{"service", "https"}}); err != nil {
		return err
	}
	name := d.cfg.Name
	cmds := []command{
		{Op: "set", Path: []string{"pki", "certificate", name, "certificate", body(pair.Certificate[0])}},
		{Op: "set", Path: []string{"pki", "certificate", name, "private", "key", keyB64}},
	}
	if len(pair.Certificate) == 2 {
		cmds = append(cmds,
			command{Op: "set", Path: []string{"pki", "ca", name + "-ca", "certificate", body(pair.Certificate[1])}},
			command{Op: "set", Path: []string{"service", "https", "certificates", "ca-certificate", name + "-ca"}})
	}
	cmds = append(cmds, command{Op: "set", Path: []string{"service", "https", "certificates", "certificate", name}})
	_, err = d.post(ctx, "/configure", cmds, keyB64)
	if err != nil && !errors.Is(err, errDropped) {
		return err
	}
	if errors.Is(err, errDropped) {
		// Never send the change again: wait for the router to serve it.
		leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
		leaf, _ := x509.ParseCertificate(pair.Certificate[0])
		serverName := leaf.Subject.CommonName
		if len(leaf.DNSNames) > 0 {
			serverName = leaf.DNSNames[0]
		}
		vctx, cancel := context.WithTimeout(ctx, d.verifyWait)
		defer cancel()
		if err := certpush.Verify(vctx, d.address, serverName, leafPEM); err != nil {
			return errors.New("vyos: the connection closed during the change and the router doesn't serve the new certificate; check it before running again")
		}
	}
	// Save, so a reboot keeps it. The HTTPS server may still be restarting.
	var last error
	for i := 0; i < 10; i++ {
		_, last = d.post(ctx, "/config-file", command{Op: "save"})
		if last == nil {
			return nil
		}
		if !errors.Is(last, errDropped) && !strings.Contains(last.Error(), "HTTPS request failed") {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return fmt.Errorf("vyos: the certificate is active but saving the configuration failed (it is lost at the next reboot): %w", last)
}
