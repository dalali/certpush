// Package kong installs data-plane TLS certificates through the Kong Gateway
// Admin API in DB-backed deployments. It does not change Kong's Admin API
// certificate or move an existing SNI from one certificate to another.
package kong

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the Admin API and separate TLS listener settings.
type Config struct {
	BaseURL    string // HTTPS Admin API URL, including workspace path if used.
	VerifyAddr string // Data-plane TLS listener as host:port.
	AdminToken string // Kong-Admin-Token for optional Enterprise RBAC.
	Insecure   bool   // Skip Admin API TLS verification only.
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{
	"CERTPUSH_KONG_URL",
	"CERTPUSH_KONG_VERIFY_ADDR",
	"CERTPUSH_KONG_ADMIN_TOKEN (optional)",
	"CERTPUSH_KONG_INSECURE (optional)",
}

// ConfigFromEnv reads the CERTPUSH_KONG_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("kong", "KONG")
	c := Config{
		BaseURL:    r.Str("URL", true),
		VerifyAddr: r.Str("VERIFY_ADDR", true),
		AdminToken: r.Str("ADMIN_TOKEN", false),
		Insecure:   r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device represents a Kong Gateway TLS listener managed through its Admin API.
type Device struct {
	base       *url.URL
	verifyAddr string
	adminToken string
	client     *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a Kong Gateway device.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("kong: Admin API URL must use HTTPS and have no credentials, query, or fragment")
	}
	host, port, err := net.SplitHostPort(cfg.VerifyAddr)
	p, portErr := strconv.Atoi(port)
	if err != nil || host == "" || strings.ContainsAny(host, " /\t\r\n") || portErr != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("kong: verification address must be a host:port")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	// A redirect could carry the private key or RBAC token, or change which
	// certificate a request addresses. Use exactly the configured API.
	safe := *client
	safe.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Device{base: u, verifyAddr: cfg.VerifyAddr, adminToken: cfg.AdminToken, client: &safe}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "kong" }

// Address implements certpush.Device.
func (d *Device) Address() string { return d.verifyAddr }

type certificate struct {
	ID      string   `json:"id"`
	SNIs    []string `json:"snis"`
	Tags    []string `json:"tags"`
	AltCert string   `json:"cert_alt,omitempty"`
	AltKey  string   `json:"key_alt,omitempty"`
}

type upload struct {
	Cert string   `json:"cert"`
	Key  string   `json:"key"`
	SNIs []string `json:"snis,omitempty"`
	Tags []string `json:"tags,omitempty"`
}

func (d *Device) api(ctx context.Context, method, path string, body, out any) (bool, error) {
	headers := map[string]string{}
	if d.adminToken != "" {
		// https://developer.konghq.com/how-to/enable-rbac-with-admin-api/
		headers["Kong-Admin-Token"] = d.adminToken
	}
	err := httpx.JSON(ctx, d.client, method, d.base.String()+"/certificates"+path, headers, body, out)
	if err == nil {
		return true, nil
	}
	var status *httpx.StatusError
	if errors.As(err, &status) {
		if method == http.MethodGet && status.Code == http.StatusNotFound {
			return false, nil
		}
		// The API can echo certificate/key fields in an error. Never report
		// its raw response body or expose it through a wrapped error.
		return false, devmsg.Own(fmt.Sprintf("kong: Admin API %s failed (HTTP %d)", method, status.Code))
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	return false, devmsg.Own(fmt.Sprintf("kong: Admin API %s failed (transport or response decoding)", method))
}

// Install creates one tagged certificate on first use, or replaces its PEM
// fields in place on renewal. Kong has no documented conditional write or
// transaction for certificate/SNI changes; serialize other Admin API writers
// against this operation. A failed concurrent first run is not rolled back.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if _, err := tls.X509KeyPair(cert.FullChain(), cert.KeyPEM); err != nil {
		return fmt.Errorf("kong: a valid TLS certificate and matching private key are required")
	}
	leaf, err := certpush.LeafFromPEM(cert.CertPEM)
	if err != nil {
		return fmt.Errorf("kong: invalid leaf certificate")
	}
	names := make([]string, 0, len(leaf.DNSNames))
	for _, name := range leaf.DNSNames {
		sni := strings.ToLower(strings.TrimSuffix(name, "."))
		if !validSNI(sni) {
			return fmt.Errorf("kong: invalid DNS SNI in certificate")
		}
		names = append(names, sni)
	}
	if len(names) == 0 || len(leaf.IPAddresses) != 0 {
		return fmt.Errorf("kong: certificate must identify the TLS listener by DNS names")
	}
	slices.Sort(names)
	names = slices.Compact(names)
	// The tag scopes ownership to the exact SNI set, independently of the
	// PEM or SAN order. Never set it on a pre-existing untagged certificate.
	tag := fmt.Sprintf("certpush-%x", sha256.Sum256([]byte(strings.Join(names, "\x00"))))
	var id string
	missing := 0
	for _, name := range names {
		var cur certificate
		// GET by literal SNI returns its certificate and complete SNI list.
		// https://github.com/Kong/kong/blob/master/kong-admin-api.yml
		// https://github.com/Kong/kong/blob/master/kong/api/routes/certificates.lua
		found, err := d.api(ctx, http.MethodGet, "/"+url.PathEscape(name), nil, &cur)
		if err != nil {
			return err
		}
		if !found {
			missing++
			continue
		}
		slices.Sort(cur.SNIs)
		if !uuid(cur.ID) || !slices.Contains(cur.Tags, tag) || !slices.Equal(cur.SNIs, names) ||
			(id != "" && cur.ID != id) {
			if certpushTagged(cur.Tags) {
				return fmt.Errorf("kong: SNI %q is bound differently from what certpush expects (a certificate tagged for another set of names, or different IDs); nothing changed: check which certificate owns the name and what uses it before changing the names", name)
			}
			return fmt.Errorf("kong: SNI %q is already bound to a certificate certpush didn't create; nothing changed", name)
		}
		// Kong can prefer the alternate for clients that support its key
		// type, so changing only the primary pair is not an unambiguous
		// renewal. Leave dual-pair entities alone.
		// https://developer.konghq.com/operator/reference/custom-resources/
		if cur.AltCert != "" || cur.AltKey != "" {
			return errors.New("kong: the managed certificate has an alternate certificate or key; renew both through Kong, nothing changed")
		}
		id = cur.ID
	}
	payload := upload{Cert: string(cert.FullChain()), Key: string(cert.KeyPEM)}
	if missing == len(names) {
		// POST with SNIs rejects names already bound to another certificate.
		// https://developer.konghq.com/gateway/entities/certificate/
		payload.SNIs, payload.Tags = names, []string{tag}
		_, err = d.api(ctx, http.MethodPost, "", payload, nil)
		return devmsg.Upload("kong: create certificate", err)
	}
	if missing != 0 {
		return fmt.Errorf("kong: inconsistent existing SNI bindings; nothing changed")
	}
	// PATCH by verified UUID rather than SNI; omission of snis preserves
	// the bindings. Do not upsert or delete any certificate.
	// https://github.com/Kong/kong/blob/master/kong-admin-api.yml
	// https://github.com/Kong/kong/blob/master/kong/db/dao/certificates.lua
	_, err = d.api(ctx, http.MethodPatch, "/"+id, payload, nil)
	return devmsg.Upload("kong: update certificate", err)
}

// certpushTagged reports whether a certificate carries a tag that certpush
// set (for some set of names).
func certpushTagged(tags []string) bool {
	for _, t := range tags {
		if strings.HasPrefix(t, "certpush-") {
			return true
		}
	}
	return false
}

func validSNI(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(strings.TrimPrefix(name, "*."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return net.ParseIP(name) == nil
}

func uuid(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
