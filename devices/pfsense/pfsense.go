// Package pfsense installs a certificate on pfSense through the community
// REST API package (pfSense-pkg-RESTAPI, v2 API), which must be installed
// first: pfSense itself has no official REST API.
//
// The certificate is matched by its description. The first run creates it;
// later runs update it in place. Then the web configurator is pointed at it.
package pfsense

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
)

// Config holds the settings for one pfSense firewall.
type Config struct {
	// BaseURL is the web configurator address, for example https://fw01.example.com.
	BaseURL string
	// APIKey is a key created under System > REST API > Keys.
	APIKey string
	// Description identifies the certificate. Default "certpush".
	Description string
	// WebGUI points the web configurator at the certificate. ConfigFromEnv
	// defaults it to true; callers of New must set it, since false leaves the
	// web configurator on its old certificate.
	WebGUI     bool
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_PFSENSE_URL", "CERTPUSH_PFSENSE_API_KEY",
	"CERTPUSH_PFSENSE_DESCRIPTION (optional, default certpush)", "CERTPUSH_PFSENSE_WEBGUI (optional, default true)",
	"CERTPUSH_PFSENSE_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_PFSENSE_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("pfsense", "PFSENSE")
	c := Config{
		BaseURL:     r.Str("URL", true),
		APIKey:      r.Str("API_KEY", true),
		Description: r.Default("DESCRIPTION", "certpush"),
		WebGUI:      r.Bool("WEBGUI", true),
		Insecure:    r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a pfSense firewall.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
	settle time.Duration // how long a restart of the web GUI may take
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a pfSense device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("pfsense", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Description == "" {
		cfg.Description = "certpush"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	} else {
		// A caller's own client gets the same rule on redirects.
		client = httpx.SameHostRedirects(client)
	}
	return &Device{cfg: cfg, base: u, client: client, settle: 2 * time.Minute}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "pfsense" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

type certObj struct {
	ID    int    `json:"id"`
	RefID string `json:"refid"`
	Descr string `json:"descr"`
}

// api keeps the firewall's own text out of errors, since an answer can
// repeat what was sent, and errors end up in logs. What stays is the HTTP
// status; the firewall's log has the rest.
func (d *Device) api(ctx context.Context, method, path string, body any, out any) error {
	err := httpx.JSON(ctx, d.client, method, d.base.String()+path, map[string]string{"X-API-Key": d.cfg.APIKey}, body, out)
	var st *httpx.StatusError
	if errors.As(err, &st) {
		return &httpx.StatusError{Code: st.Code}
	}
	return err
}

// Install creates or updates the certificate and selects it for the web GUI.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("pfsense: a private key is required")
	}
	// The certificate is replaced in place, so a pair that doesn't fit must
	// not reach the firewall.
	if _, err := tls.X509KeyPair(cert.FullChain(), cert.KeyPEM); err != nil {
		return fmt.Errorf("pfsense: the private key does not match the certificate, or one of them can't be read: %w", err)
	}
	var list struct {
		Data []certObj `json:"data"`
	}
	if err := d.api(ctx, http.MethodGet, "/api/v2/system/certificates?limit=0", nil, &list); err != nil {
		return fmt.Errorf("pfsense: list certificates (is pfSense-pkg-RESTAPI installed?): %w", err)
	}
	body := map[string]any{"descr": d.cfg.Description, "crt": string(cert.FullChain()), "prv": string(cert.KeyPEM)}
	var saved struct {
		Data certObj `json:"data"`
	}
	method := http.MethodPost
	var expectedRef string
	for _, c := range list.Data {
		if c.Descr == d.cfg.Description {
			method = http.MethodPatch
			expectedRef = c.RefID
			if d.cfg.WebGUI && expectedRef == "" {
				return fmt.Errorf("pfsense: the listed certificate has no refid; cannot confirm which certificate to bind")
			}
			body["id"] = c.ID
			break
		}
	}
	if err := d.api(ctx, method, "/api/v2/system/certificate", body, &saved); err != nil {
		return devmsg.Upload("pfsense: save certificate", err)
	}
	if !d.cfg.WebGUI {
		return nil
	}
	if saved.Data.RefID == "" {
		return fmt.Errorf("pfsense: saved the certificate but the answer had no refid")
	}
	// The numeric position can change between the list and the update.
	// Certificate refid is the immutable UIDField, unlike the position:
	// https://pfrest.org/php-docs/classes/RESTAPI-Models-Certificate.html#property_refid
	// https://pfrest.org/php-docs/classes/RESTAPI-Fields-UIDField.html
	// A mismatch can mean the certificate write already hit another entry.
	// Do not bind that entry or automatically try another write.
	if method == http.MethodPatch && saved.Data.RefID != expectedRef {
		return fmt.Errorf("pfsense: the update returned a different certificate reference; certpush did not request a web GUI binding change, inspect the certificate entries before retrying")
	}
	if err := d.api(ctx, http.MethodPatch, "/api/v2/system/webgui/settings", map[string]string{"sslcertref": saved.Data.RefID}, nil); err != nil {
		err = devmsg.Upload("pfsense: select certificate for the web GUI", err)
		// The setting restarts the web server that is answering, so its
		// answer can get lost.
		if ctx.Err() == nil && guiBindingUnconfirmed(err) {
			return served.Within(ctx, d.settle, d.base, cert.FullChain(), err)
		}
		return err
	}
	return nil
}

// The final settings write can outlive its response when the GUI restarts.
// A definite HTTP refusal or cancellation is not an interrupted reply.
func guiBindingUnconfirmed(err error) bool {
	var status *httpx.StatusError
	var trust *tls.CertificateVerificationError
	if errors.As(err, &status) || errors.As(err, &trust) || errors.Is(err, context.Canceled) {
		return false
	}
	var ne net.Error
	return httpx.ConnectionDropped(err) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}
