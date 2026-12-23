// Package proxmox uploads a custom certificate and key to a Proxmox VE node
// through its API (POST /api2/json/nodes/{node}/certificates/custom) and
// restarts pveproxy so the node serves it.
//
// Proxmox VE also has its own ACME client; use this provider when the
// certificate comes from elsewhere, for example a central lego run.
package proxmox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the connection settings for one node.
type Config struct {
	// BaseURL is the API address, for example https://pve01.example.com:8006.
	BaseURL string
	// Node is the node name as shown in the Proxmox UI.
	Node string
	// TokenID is an API token id, for example certpush@pve!deploy.
	TokenID string
	// TokenSecret is the API token secret.
	TokenSecret string
	// Insecure skips TLS verification of the API.
	Insecure   bool
	HTTPClient *http.Client
}

// Env variable names.
const (
	EnvURL         = "CERTPUSH_PROXMOX_URL"
	EnvNode        = "CERTPUSH_PROXMOX_NODE"
	EnvTokenID     = "CERTPUSH_PROXMOX_TOKEN_ID"
	EnvTokenSecret = "CERTPUSH_PROXMOX_TOKEN_SECRET"
	EnvInsecure    = "CERTPUSH_PROXMOX_INSECURE"
)

// ConfigFromEnv reads the CERTPUSH_PROXMOX_* variables.
func ConfigFromEnv() (Config, error) {
	c := Config{
		BaseURL:     os.Getenv(EnvURL),
		Node:        os.Getenv(EnvNode),
		TokenID:     os.Getenv(EnvTokenID),
		TokenSecret: os.Getenv(EnvTokenSecret),
	}
	if v := os.Getenv(EnvInsecure); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("proxmox: %s: %w", EnvInsecure, err)
		}
		c.Insecure = b
	}
	var missing []string
	for _, kv := range [][2]string{{EnvURL, c.BaseURL}, {EnvNode, c.Node}, {EnvTokenID, c.TokenID}, {EnvTokenSecret, c.TokenSecret}} {
		if kv[1] == "" {
			missing = append(missing, kv[0])
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("proxmox: missing settings: %s", strings.Join(missing, ", "))
	}
	return c, nil
}

// Device is a Proxmox VE node.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a Proxmox VE device.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("proxmox: invalid URL %q", cfg.BaseURL)
	}
	if cfg.Node == "" {
		return nil, fmt.Errorf("proxmox: node name is required")
	}
	client := cfg.HTTPClient
	if client == nil {
		// Like every other API provider: honors HTTPS_PROXY and refuses
		// redirects to another host, which would carry the API token and key.
		client = httpx.Client(cfg.Insecure)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "proxmox" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.base.Port() != "" {
		return d.base.Host
	}
	return net.JoinHostPort(d.base.Hostname(), "8006")
}

// Install uploads the certificate chain and key, replacing the node's custom
// certificate, and asks Proxmox to restart pveproxy.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("proxmox: a private key is required")
	}
	form := url.Values{}
	form.Set("certificates", string(cert.FullChain()))
	form.Set("key", string(cert.KeyPEM))
	form.Set("force", "1")
	form.Set("restart", "1")
	endpoint := fmt.Sprintf("%s/api2/json/nodes/%s/certificates/custom", d.base.String(), url.PathEscape(d.cfg.Node))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", fmt.Sprintf("PVEAPIToken=%s=%s", d.cfg.TokenID, d.cfg.TokenSecret))
	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("proxmox: upload: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Errors  map[string]string `json:"errors"`
			Message string            `json:"message"`
		}
		_ = json.Unmarshal(data, &e)
		msg := resp.Status
		if len(e.Errors) > 0 {
			msg = fmt.Sprint(e.Errors)
		}
		return fmt.Errorf("proxmox: upload: %s", msg)
	}
	return nil
}
