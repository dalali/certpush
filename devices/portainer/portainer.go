// Package portainer replaces Portainer Server's own web-interface certificate
// through its HTTPS API. It does not modify agent or environment certificates.
package portainer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
)

// Config holds the Portainer Server HTTPS URL and an administrator API token.
type Config struct {
	BaseURL string
	APIKey  string
	// Insecure turns off server authentication for the API (it is still
	// HTTPS; Portainer starts with a self-signed certificate): anyone on the
	// path could pose as it. Only for trusted private networks.
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_PORTAINER_URL", "CERTPUSH_PORTAINER_API_KEY", "CERTPUSH_PORTAINER_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_PORTAINER_* settings.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("portainer", "PORTAINER")
	cfg := Config{BaseURL: r.Str("URL", true), APIKey: r.Str("API_KEY", true), Insecure: r.Bool("INSECURE", false)}
	return cfg, r.Err()
}

// Device is a Portainer Server.
type Device struct {
	endpoint string
	addr     string
	apiKey   string
	client   *http.Client
	settle   time.Duration
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a Portainer Server provider. TLS verification is enabled by
// default. Trust the initial Portainer certificate through the root store or
// supply a client with the appropriate roots.
func New(cfg Config) (*Device, error) {
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return nil, errors.New("portainer: require an HTTPS server URL without credentials, query, or fragment")
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("portainer: require an administrator API key")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	safe := *client
	// A redirect must never replay the administrator token or private key.
	safe.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Device{
		endpoint: base.JoinPath("api", "ssl").String(), addr: httpx.HostPort(base, "443"),
		apiKey: cfg.APIKey, client: &safe, settle: 20 * time.Second,
	}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "portainer" }

// Address is the HTTPS listener serving the Portainer UI.
func (d *Device) Address() string { return d.addr }

// Install uploads the PEM chain and matching private key without changing the
// HTTP-enabled policy. The Portainer API can restart its listener after saving.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	chain := cert.FullChain()
	if _, err := tls.X509KeyPair(chain, cert.KeyPEM); err != nil {
		return errors.New("portainer: a valid certificate and matching PEM private key are required")
	}

	// Portainer v2.39 API: PUT /ssl (under /api), JSON, 204 on success.
	// https://api-docs.portainer.io/?edition=ce&version=2.39.0
	// https://github.com/portainer/portainer/blob/2.39.0/api/http/handler/ssl/ssl_update.go
	// Authentication: https://docs.portainer.io/api/access
	// Omit HTTPEnabled entirely so Portainer does not change that setting.
	body, err := json.Marshal(struct {
		Cert string
		Key  string
	}{string(chain), string(cert.KeyPEM)})
	if err != nil {
		return errors.New("portainer: could not encode certificate upload")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, d.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("portainer: could not construct certificate upload request")
	}
	req.Header.Set("X-API-Key", d.apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// The cause stays in the error, so that a lost answer or a timeout
		// isn't taken for a refusal by Portainer.
		failed := devmsg.Upload("portainer: upload did not return a response; check API connectivity and the served certificate", err)
		if httpx.ConnectionDropped(err) {
			// The listener may have restarted while returning the response.
			// Check the exact leaf on a fresh connection without replaying the upload.
			base := &url.URL{Scheme: "https", Host: d.addr}
			checkErr := served.Within(ctx, d.settle, base, cert.CertPEM, failed)
			if checkErr != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			return checkErr
		}
		return failed
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		// Server error bodies may contain uploaded material; don't expose them.
		return fmt.Errorf("portainer: certificate upload failed (HTTP %d)", resp.StatusCode)
	}
	return nil
}
