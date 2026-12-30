// Package apisix installs a certificate on Apache APISIX's data plane through
// the Admin API. Reserve one SSL resource ID for each certpush-managed
// certificate; the PUT replaces the entire object at that ID.
package apisix

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one APISIX SSL resource.
type Config struct {
	BaseURL    string // HTTPS Admin API base, not the gateway's TLS listener.
	APIKey     string // Admin API key.
	SSLID      string // ID reserved for this certpush-managed SSL resource.
	VerifyAddr string // Data-plane TLS listener (host:port).
	// Insecure turns off server authentication for the Admin API (it is still
	// HTTPS): anyone on the path could pose as it. Only for trusted private
	// networks; prefer an Admin API certificate certpush can check.
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_APISIX_URL", "CERTPUSH_APISIX_API_KEY",
	"CERTPUSH_APISIX_SSL_ID", "CERTPUSH_APISIX_VERIFY_ADDR", "CERTPUSH_APISIX_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_APISIX_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("apisix", "APISIX")
	cfg := Config{BaseURL: r.Str("URL", true), APIKey: r.Str("API_KEY", true),
		SSLID: r.Str("SSL_ID", true), VerifyAddr: r.Str("VERIFY_ADDR", true), Insecure: r.Bool("INSECURE", false)}
	return cfg, r.Err()
}

// Device is an APISIX SSL resource.
type Device struct {
	cfg      Config
	endpoint string
	client   *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

var sslID = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")

// New returns an APISIX device with a separate admin and verification address.
func New(cfg Config) (*Device, error) {
	base, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || base.Scheme != "https" || base.Hostname() == "" ||
		base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return nil, errors.New("apisix: an HTTPS Admin API URL without credentials, query, or fragment is required")
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("apisix: an Admin API key is required")
	}
	if !sslID.MatchString(cfg.SSLID) {
		return nil, errors.New("apisix: SSL ID must contain 1–64 letters, digits, underscores or hyphens")
	}
	host, port, err := net.SplitHostPort(cfg.VerifyAddr)
	n, portErr := strconv.Atoi(port)
	if err != nil || host == "" || strings.ContainsAny(host, " /?#") || portErr != nil || n < 1 || n > 65535 {
		return nil, errors.New("apisix: verification address must be host:port")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	// Never send an admin key or certificate private key to a redirect target.
	safeClient := *client
	safeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Device{cfg: cfg, endpoint: base.String() + "/apisix/admin/ssls/" + cfg.SSLID, client: &safeClient}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "apisix" }

// Address returns the data-plane listener for post-install TLS verification.
func (d *Device) Address() string { return d.cfg.VerifyAddr }

type sslResource struct {
	Cert string   `json:"cert"`
	Key  string   `json:"key"`
	SNIs []string `json:"snis"`
}

// Install puts the signed chain and key at the dedicated SSL resource ID.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return errors.New("apisix: a private key is required")
	}
	leaf, err := certpush.LeafFromPEM(cert.CertPEM)
	if err != nil {
		return errors.New("apisix: invalid leaf certificate")
	}
	if len(leaf.DNSNames) == 0 {
		return errors.New("apisix: certificate must have a DNS SAN for SNI")
	}
	// Check the leaf used for SNI before replacing the SSL resource.
	// A separate intermediate cannot substitute for a missing leaf.
	if _, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM); err != nil {
		return errors.New("apisix: a matching PEM certificate and private key are required")
	}
	snis := make([]string, 0, len(leaf.DNSNames))
	seen := make(map[string]bool)
	for _, name := range leaf.DNSNames {
		sni := strings.ToLower(strings.TrimSuffix(name, "."))
		if !seen[sni] {
			snis = append(snis, sni)
			seen[sni] = true
		}
	}
	// APISIX Admin API: https://apisix.apache.org/docs/apisix/admin-api/#ssl
	// PUT creates or replaces the SSL resource at the given ID.
	body := sslResource{Cert: string(cert.FullChain()), Key: string(cert.KeyPEM), SNIs: snis}
	err = httpx.JSON(ctx, d.client, http.MethodPut, d.endpoint,
		map[string]string{"X-API-KEY": d.cfg.APIKey}, body, nil)
	if err == nil {
		return nil
	}
	var status *httpx.StatusError
	if errors.As(err, &status) {
		// The Admin API can echo request material. Do not include its body.
		return fmt.Errorf("apisix: write SSL resource: HTTP %d", status.Code)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("apisix: write SSL resource: %w", ctx.Err())
	}
	// Custom transports may also include credentials in their error text.
	return errors.New("apisix: SSL resource request failed")
}
