// Package opnsense installs a certificate on OPNsense through its official
// API (System > Trust, OPNsense 24.7 and later) and restarts the web GUI.
//
// OPNsense's API can't yet choose which certificate the web GUI uses, so the
// certificate is matched by description and replaced in place. On the first
// run certpush creates it; select it once under System > Settings >
// Administration, and every later run updates it for you.
//
// The Trust API takes exactly one certificate per entry, so only the leaf is
// stored in the certificate; intermediates are imported as authorities
// (System > Trust > Authorities) when missing, and OPNsense links them by
// issuer so the web GUI serves the full chain.
package opnsense

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one OPNsense firewall.
type Config struct {
	// BaseURL is the web GUI address, for example https://fw01.example.com.
	BaseURL string
	// APIKey and APISecret come from System > Access > Users > API keys.
	APIKey    string
	APISecret string
	// Description identifies the certificate. Default "certpush".
	Description string
	// RestartWebGUI restarts the web GUI after the update. ConfigFromEnv
	// defaults it to true; callers of New must set it, since false means the
	// web GUI keeps serving the old certificate until it restarts.
	RestartWebGUI bool
	Insecure      bool
	HTTPClient    *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_OPNSENSE_URL", "CERTPUSH_OPNSENSE_API_KEY", "CERTPUSH_OPNSENSE_API_SECRET",
	"CERTPUSH_OPNSENSE_DESCRIPTION (optional, default certpush)", "CERTPUSH_OPNSENSE_RESTART_WEBGUI (optional, default true)",
	"CERTPUSH_OPNSENSE_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_OPNSENSE_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("opnsense", "OPNSENSE")
	c := Config{
		BaseURL:       r.Str("URL", true),
		APIKey:        r.Str("API_KEY", true),
		APISecret:     r.Str("API_SECRET", true),
		Description:   r.Default("DESCRIPTION", "certpush"),
		RestartWebGUI: r.Bool("RESTART_WEBGUI", true),
		Insecure:      r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is an OPNsense firewall.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
	// Created is true when the last Install created the certificate rather
	// than updating it, meaning it still has to be selected in the GUI once.
	Created bool
}

var _ certpush.Uploader = (*Device)(nil)

// New returns an OPNsense device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("opnsense", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if err := httpx.RequireHTTPS("opnsense", u); err != nil {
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
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "opnsense" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

func (d *Device) api(ctx context.Context, method, path string, body any, out any) error {
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(d.cfg.APIKey+":"+d.cfg.APISecret))
	return httpx.JSON(ctx, d.client, method, d.base.String()+path, map[string]string{"Authorization": auth}, body, out)
}

// Install updates (or on the first run creates) the certificate and restarts
// the web GUI.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("opnsense: a private key is required")
	}
	// Check the actual leaf to be imported before any API calls, especially
	// before adding authorities. ChainPEM alone cannot supply the leaf.
	leaf, _ := certpush.SplitLeaf(cert.CertPEM)
	if _, err := tls.X509KeyPair(leaf, cert.KeyPEM); err != nil {
		return fmt.Errorf("opnsense: a matching PEM certificate and private key are required")
	}
	var search struct {
		Rows []struct {
			UUID  string `json:"uuid"`
			Descr string `json:"descr"`
		} `json:"rows"`
	}
	if err := d.api(ctx, http.MethodGet, "/api/trust/cert/search", nil, &search); err != nil {
		return fmt.Errorf("opnsense: list certificates: %w", err)
	}
	uuid := ""
	for _, r := range search.Rows {
		if r.Descr == d.cfg.Description {
			uuid = r.UUID
			break
		}
	}
	// The Trust API refuses a crt_payload with more than one certificate in
	// it, so send the leaf and import the
	// intermediates as authorities first; OPNsense links the leaf to them by
	// issuer and serves the chain from there.
	_, chain := certpush.SplitLeaf(cert.FullChain())
	if err := d.importIntermediates(ctx, chain); err != nil {
		return err
	}
	body := map[string]any{"cert": map[string]string{
		"action":               "import",
		"descr":                d.cfg.Description,
		"cert_type":            "usr_cert",
		"private_key_location": "firewall",
		"crt_payload":          string(leaf),
		"prv_payload":          string(cert.KeyPEM),
		"csr_payload":          "",
	}}
	var res struct {
		Result      string         `json:"result"`
		Validations map[string]any `json:"validations"`
	}
	path := "/api/trust/cert/add"
	if uuid != "" {
		path = "/api/trust/cert/set/" + url.PathEscape(uuid)
	}
	if err := d.api(ctx, http.MethodPost, path, body, &res); err != nil {
		return devmsg.Upload("opnsense: save certificate", err)
	}
	if res.Result != "saved" {
		return fmt.Errorf("opnsense: save certificate: not saved (%d fields refused; the device's words are kept out of this message)", len(res.Validations))
	}
	d.Created = uuid == ""
	if d.cfg.RestartWebGUI {
		// The web GUI answers this call from the server it restarts, so
		// OPNsense often closes the connection without an answer (seen on
		// 26.7); the verification afterwards shows whether it worked.
		if err := d.api(ctx, http.MethodPost, "/api/core/service/restart/webgui", map[string]string{}, nil); err != nil && !httpx.ConnectionDropped(err) {
			return fmt.Errorf("opnsense: restart web GUI: %w", err)
		}
	}
	return nil
}

// importIntermediates adds each certificate in chainPEM to the trust store
// as an authority unless an authority with the same certificate exists.
func (d *Device) importIntermediates(ctx context.Context, chainPEM []byte) error {
	var certs []*x509.Certificate
	for rest := chainPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return fmt.Errorf("opnsense: chain certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil
	}
	var search struct {
		Rows []struct {
			CrtPayload string `json:"crt_payload"`
		} `json:"rows"`
	}
	if err := d.api(ctx, http.MethodGet, "/api/trust/ca/search", nil, &search); err != nil {
		return fmt.Errorf("opnsense: list authorities: %w", err)
	}
	have := map[string]bool{}
	for _, r := range search.Rows {
		if b, _ := pem.Decode([]byte(r.CrtPayload)); b != nil {
			have[string(b.Bytes)] = true
		}
	}
	for _, c := range certs {
		if have[string(c.Raw)] {
			continue
		}
		descr := c.Subject.CommonName
		if descr == "" {
			descr = c.Subject.String()
		}
		body := map[string]any{"ca": map[string]string{
			"action":      "existing",
			"descr":       descr,
			"crt_payload": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})),
			"prv_payload": "",
		}}
		var res struct {
			Result      string         `json:"result"`
			Validations map[string]any `json:"validations"`
		}
		if err := d.api(ctx, http.MethodPost, "/api/trust/ca/add", body, &res); err != nil {
			return devmsg.Upload(fmt.Sprintf("opnsense: import intermediate %q", descr), err)
		}
		if res.Result != "saved" {
			return devmsg.Upload(fmt.Sprintf("opnsense: import intermediate %q", descr), devmsg.Said("not saved", res.Result+" "+fmt.Sprint(res.Validations)))
		}
		have[string(c.Raw)] = true
	}
	return nil
}

// Note returns a one-time instruction after the first run.
func (d *Device) Note() string {
	if !d.Created {
		return ""
	}
	return "opnsense: created certificate \"" + d.cfg.Description + "\". Select it once under System > Settings > Administration > SSL Certificate; later runs update it in place."
}
