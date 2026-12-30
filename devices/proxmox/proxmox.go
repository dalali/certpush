// Package proxmox uploads a custom certificate and key to a Proxmox VE node
// or a Proxmox Backup Server through its API
// (POST /api2/json/nodes/{node}/certificates/custom) and restarts the proxy
// (pveproxy or proxmox-backup-proxy) so it serves it.
//
// Both also have their own ACME client; use this provider when the
// certificate comes from elsewhere, for example a central lego run.
package proxmox

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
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
	Insecure bool
	// Product is "pve" (Proxmox VE, the default) or "pbs" (Proxmox Backup
	// Server): they differ in the token header and the default port.
	Product    string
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

// PBS env variable names.
const (
	EnvPBSURL         = "CERTPUSH_PBS_URL"
	EnvPBSNode        = "CERTPUSH_PBS_NODE"
	EnvPBSTokenID     = "CERTPUSH_PBS_TOKEN_ID"
	EnvPBSTokenSecret = "CERTPUSH_PBS_TOKEN_SECRET"
	EnvPBSInsecure    = "CERTPUSH_PBS_INSECURE"
)

// PBSConfigFromEnv reads the CERTPUSH_PBS_* variables for a Proxmox Backup
// Server. The node defaults to "localhost", which PBS accepts for itself.
func PBSConfigFromEnv() (Config, error) {
	c := Config{
		BaseURL:     os.Getenv(EnvPBSURL),
		Node:        os.Getenv(EnvPBSNode),
		TokenID:     os.Getenv(EnvPBSTokenID),
		TokenSecret: os.Getenv(EnvPBSTokenSecret),
		Product:     "pbs",
	}
	if c.Node == "" {
		c.Node = "localhost"
	}
	if v := os.Getenv(EnvPBSInsecure); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("proxmoxbackup: %s: %w", EnvPBSInsecure, err)
		}
		c.Insecure = b
	}
	var missing []string
	for _, kv := range [][2]string{{EnvPBSURL, c.BaseURL}, {EnvPBSTokenID, c.TokenID}, {EnvPBSTokenSecret, c.TokenSecret}} {
		if kv[1] == "" {
			missing = append(missing, kv[0])
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("proxmoxbackup: missing settings: %s", strings.Join(missing, ", "))
	}
	return c, nil
}

// Device is a Proxmox VE node or Proxmox Backup Server.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a Proxmox VE device.
func New(cfg Config) (*Device, error) {
	switch cfg.Product {
	case "":
		cfg.Product = "pve"
	case "pve", "pbs":
	default:
		return nil, fmt.Errorf("proxmox: product must be pve or pbs, not %q", cfg.Product)
	}
	d := &Device{cfg: cfg}
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%s: invalid URL %s", d.Name(), httpx.ShowURL(cfg.BaseURL))
	}
	if err := httpx.RequireHTTPS(d.Name(), u); err != nil {
		return nil, err
	}
	if cfg.Node == "" {
		return nil, fmt.Errorf("%s: node name is required", d.Name())
	}
	client := cfg.HTTPClient
	if client == nil {
		// Like every other API provider: honors HTTPS_PROXY and refuses
		// redirects to another host, which would carry the API token and key.
		client = httpx.Client(cfg.Insecure)
	} else {
		// A caller's own client gets the same rule on redirects.
		client = httpx.SameHostRedirects(client)
	}
	d.base, d.client = u, client
	return d, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string {
	if d.cfg.Product == "pbs" {
		return "proxmoxbackup"
	}
	return "proxmox"
}

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.base.Port() != "" {
		return d.base.Host
	}
	if d.cfg.Product == "pbs" {
		return net.JoinHostPort(d.base.Hostname(), "8007")
	}
	return net.JoinHostPort(d.base.Hostname(), "8006")
}

// authHeader is the API token header: PVE joins id and secret with "=",
// PBS with ":".
func (d *Device) authHeader() string {
	if d.cfg.Product == "pbs" {
		return fmt.Sprintf("PBSAPIToken=%s:%s", d.cfg.TokenID, d.cfg.TokenSecret)
	}
	return fmt.Sprintf("PVEAPIToken=%s=%s", d.cfg.TokenID, d.cfg.TokenSecret)
}

// Install uploads the certificate chain and key, replacing the node's custom
// certificate, and asks Proxmox to restart pveproxy.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("%s: a private key is required", d.Name())
	}
	// Validate the leaf, not the combined chain: a separate intermediate
	// must not substitute for a missing leaf.
	if _, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM); err != nil {
		return fmt.Errorf("%s: a matching PEM certificate and private key are required", d.Name())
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
	req.Header.Set("Authorization", d.authHeader())
	resp, err := d.client.Do(req)
	if err != nil {
		return devmsg.Upload(d.Name()+": upload", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		// The request carried the key, so the device's own words stay out
		// of the error: only the status is kept, with a fixed hint for the
		// commonest first mistakes.
		hint := ""
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			hint = " (the API token was not accepted: check the token ID, with its user and realm, and the secret)"
		case http.StatusForbidden:
			hint = " (the API token lacks a right: Sys.Modify on /nodes/<node> for Proxmox VE, the Admin role on /system/certificates for Proxmox Backup Server; with privilege separation the token itself needs it too)"
		}
		return fmt.Errorf("%s: upload: HTTP %d%s", d.Name(), resp.StatusCode, hint)
	}
	return nil
}
