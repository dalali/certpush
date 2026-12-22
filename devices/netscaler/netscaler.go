// Package netscaler installs a certificate on a NetScaler ADC (formerly
// Citrix ADC) through the NITRO REST API: it uploads the certificate bundle
// and key to /nsconfig/ssl, updates (or on the first run creates) a
// certificate-key pair, and saves the configuration.
//
// Virtual servers bound to the certificate-key pair serve the new
// certificate as soon as it is updated.
package netscaler

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one appliance.
type Config struct {
	// BaseURL is the management address (NSIP), for example https://adc01.example.com.
	BaseURL  string
	Username string
	Password string
	// CertKey is the certificate-key pair name. Default "certpush".
	CertKey string
	// VerifyAddr is the virtual server address (host:port) that serves the
	// certificate, for 'verify'. Defaults to the management address.
	VerifyAddr string
	// Save saves the running configuration afterwards. Default true.
	Save       bool
	Insecure   bool
	HTTPClient *http.Client
	now        func() time.Time
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_NETSCALER_URL", "CERTPUSH_NETSCALER_USERNAME", "CERTPUSH_NETSCALER_PASSWORD",
	"CERTPUSH_NETSCALER_CERTKEY (optional, default certpush)", "CERTPUSH_NETSCALER_VERIFY_ADDR (optional, vserver host:port)",
	"CERTPUSH_NETSCALER_SAVE (optional, default true)", "CERTPUSH_NETSCALER_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_NETSCALER_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("netscaler", "NETSCALER")
	c := Config{
		BaseURL:    r.Str("URL", true),
		Username:   r.Str("USERNAME", true),
		Password:   r.Str("PASSWORD", true),
		CertKey:    r.Default("CERTKEY", "certpush"),
		VerifyAddr: r.Str("VERIFY_ADDR", false),
		Save:       r.Bool("SAVE", true),
		Insecure:   r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a NetScaler ADC.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a NetScaler device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("netscaler", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.CertKey == "" {
		cfg.CertKey = "certpush"
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "netscaler" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.VerifyAddr != "" {
		if _, _, err := net.SplitHostPort(d.cfg.VerifyAddr); err == nil {
			return d.cfg.VerifyAddr
		}
		return net.JoinHostPort(d.cfg.VerifyAddr, "443")
	}
	return httpx.HostPort(d.base, "443")
}

func (d *Device) api(ctx context.Context, method, path string, body any) error {
	h := map[string]string{"X-NITRO-USER": d.cfg.Username, "X-NITRO-PASS": d.cfg.Password}
	return httpx.JSON(ctx, d.client, method, d.base.String()+"/nitro/v1/config"+path, h, body, nil)
}

func (d *Device) upload(ctx context.Context, name string, data []byte) error {
	return d.api(ctx, http.MethodPost, "/systemfile", map[string]any{"systemfile": map[string]string{
		"filename":     name,
		"filelocation": "/nsconfig/ssl",
		"filecontent":  base64.StdEncoding.EncodeToString(data),
		"fileencoding": "BASE64",
	}})
}

// Install uploads the files and points the certificate-key pair at them.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("netscaler: a private key is required")
	}
	stamp := httpx.Stamp(d.cfg.now())
	crt, key := d.cfg.CertKey+"-"+stamp+".crt", d.cfg.CertKey+"-"+stamp+".key"
	if err := d.upload(ctx, crt, cert.FullChain()); err != nil {
		return fmt.Errorf("netscaler: upload %s: %w", crt, err)
	}
	if err := d.upload(ctx, key, cert.KeyPEM); err != nil {
		return fmt.Errorf("netscaler: upload %s: %w", key, err)
	}
	exists := true
	if err := d.api(ctx, http.MethodGet, "/sslcertkey/"+url.PathEscape(d.cfg.CertKey), nil); err != nil {
		var se *httpx.StatusError
		if !errors.As(err, &se) || (se.Code != http.StatusNotFound && se.Code != 599) {
			return fmt.Errorf("netscaler: look up %s: %w", d.cfg.CertKey, err)
		}
		exists = false
	}
	if exists {
		err := d.api(ctx, http.MethodPost, "/sslcertkey?action=update", map[string]any{"sslcertkey": map[string]any{
			"certkey": d.cfg.CertKey, "cert": crt, "key": key, "nodomaincheck": true,
		}})
		if err != nil {
			return fmt.Errorf("netscaler: update %s: %w", d.cfg.CertKey, err)
		}
	} else {
		err := d.api(ctx, http.MethodPost, "/sslcertkey", map[string]any{"sslcertkey": map[string]any{
			"certkey": d.cfg.CertKey, "cert": crt, "key": key, "bundle": "YES",
		}})
		if err != nil {
			return fmt.Errorf("netscaler: create %s: %w", d.cfg.CertKey, err)
		}
	}
	if d.cfg.Save {
		if err := d.api(ctx, http.MethodPost, "/nsconfig?action=save", map[string]any{"nsconfig": map[string]any{}}); err != nil {
			return fmt.Errorf("netscaler: save configuration: %w", err)
		}
	}
	return nil
}
