// Package vcenter replaces the vCenter Server machine SSL certificate through
// the vSphere Automation REST API (vSphere 7.0 Update 2 and later):
// POST /api/session to log in, then
// PUT /api/vcenter/certificate-management/vcenter/tls.
//
// vCenter restarts its services after the change; it can take several minutes
// before it serves the new certificate, so give 'verify' a long timeout.
package vcenter

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one vCenter Server.
type Config struct {
	// BaseURL is the vCenter address, for example https://vcsa01.example.com.
	BaseURL  string
	Username string // for example administrator@vsphere.local
	Password string
	// RootCertPEM is the root CA of the new certificate. vCenter needs the
	// chain up to a root it trusts; when empty the intermediates from the
	// certificate are sent and the root must already be trusted.
	RootCertPEM []byte
	Insecure    bool
	HTTPClient  *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_VCENTER_URL", "CERTPUSH_VCENTER_USERNAME", "CERTPUSH_VCENTER_PASSWORD",
	"CERTPUSH_VCENTER_ROOT_CERT_FILE (optional, root CA PEM)", "CERTPUSH_VCENTER_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_VCENTER_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("vcenter", "VCENTER")
	c := Config{
		BaseURL:     r.Str("URL", true),
		Username:    r.Str("USERNAME", true),
		Password:    r.Str("PASSWORD", true),
		RootCertPEM: r.File("ROOT_CERT_FILE"),
		Insecure:    r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a vCenter Server.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a vCenter device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("vcenter", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "vcenter" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

func (d *Device) session(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+"/api/session", nil)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	data, err := httpx.Do(d.client, req)
	if err != nil {
		return "", fmt.Errorf("vcenter: login: %w", err)
	}
	var id string
	if err := jsonString(data, &id); err != nil || id == "" {
		return "", fmt.Errorf("vcenter: login: no session id in answer")
	}
	return id, nil
}

// Install replaces the machine SSL certificate.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("vcenter: a private key is required")
	}
	sid, err := d.session(ctx)
	if err != nil {
		return err
	}
	h := map[string]string{"vmware-api-session-id": sid}
	defer func() {
		_ = httpx.JSON(context.Background(), d.client, http.MethodDelete, d.base.String()+"/api/session", h, nil, nil)
	}()
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	root := chain
	if len(d.cfg.RootCertPEM) > 0 {
		root = append(append(append([]byte{}, chain...), '\n'), d.cfg.RootCertPEM...)
	}
	body := map[string]string{"cert": string(leaf), "key": string(cert.KeyPEM)}
	if len(root) > 0 {
		body["root_cert"] = string(root)
	}
	if err := httpx.JSON(ctx, d.client, http.MethodPut, d.base.String()+"/api/vcenter/certificate-management/vcenter/tls", h, body, nil); err != nil {
		return fmt.Errorf("vcenter: replace certificate: %w", err)
	}
	return nil
}
