// Package bigip installs a certificate on an F5 BIG-IP through iControl
// REST: it uploads the certificate, key and chain, installs them as
// SSL objects (replacing earlier versions with the same names), optionally
// points a client SSL profile at them, and saves the configuration.
package bigip

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one BIG-IP.
type Config struct {
	// BaseURL is the management address, for example https://bigip01.example.com.
	BaseURL  string
	Username string
	Password string
	// ObjectName names the SSL objects: <name>.crt, <name>.key, <name>-chain.crt.
	// Default "certpush".
	ObjectName string
	// Profile, when set, is the client SSL profile (for example
	// "/Common/www-clientssl") whose default cert-key-chain is set to them.
	Profile string
	// VerifyAddr is the virtual server address (host:port) for 'verify'.
	VerifyAddr string
	// Save saves the configuration afterwards. Default true.
	Save       bool
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_BIGIP_URL", "CERTPUSH_BIGIP_USERNAME", "CERTPUSH_BIGIP_PASSWORD",
	"CERTPUSH_BIGIP_OBJECT_NAME (optional, default certpush)", "CERTPUSH_BIGIP_PROFILE (optional, client SSL profile)",
	"CERTPUSH_BIGIP_VERIFY_ADDR (optional, virtual server host:port)", "CERTPUSH_BIGIP_SAVE (optional, default true)",
	"CERTPUSH_BIGIP_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_BIGIP_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("bigip", "BIGIP")
	c := Config{
		BaseURL:    r.Str("URL", true),
		Username:   r.Str("USERNAME", true),
		Password:   r.Str("PASSWORD", true),
		ObjectName: r.Default("OBJECT_NAME", "certpush"),
		Profile:    r.Str("PROFILE", false),
		VerifyAddr: r.Str("VERIFY_ADDR", false),
		Save:       r.Bool("SAVE", true),
		Insecure:   r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a BIG-IP.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a BIG-IP device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("bigip", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.ObjectName == "" {
		cfg.ObjectName = "certpush"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "bigip" }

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
	req, _ := http.NewRequest(method, "http://x", nil)
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	h := map[string]string{"Authorization": req.Header.Get("Authorization")}
	return httpx.JSON(ctx, d.client, method, d.base.String()+path, h, body, nil)
}

func (d *Device) upload(ctx context.Context, name string, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+"/mgmt/shared/file-transfer/uploads/"+url.PathEscape(name), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Range", fmt.Sprintf("0-%d/%d", len(data)-1, len(data)))
	_, err = httpx.Do(d.client, req)
	return err
}

func (d *Device) installObject(ctx context.Context, kind, name string, data []byte) error {
	if err := d.upload(ctx, name, data); err != nil {
		return fmt.Errorf("upload %s: %w", name, err)
	}
	err := d.api(ctx, http.MethodPost, "/mgmt/tm/sys/crypto/"+kind, map[string]string{
		"command":         "install",
		"name":            name,
		"from-local-file": "/var/config/rest/downloads/" + name,
	})
	if err != nil {
		return fmt.Errorf("install %s %s: %w", kind, name, err)
	}
	return nil
}

// Install installs the certificate, key and chain and updates the profile.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("bigip: a private key is required")
	}
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	n := d.cfg.ObjectName
	if err := d.installObject(ctx, "key", n+".key", cert.KeyPEM); err != nil {
		return fmt.Errorf("bigip: %w", err)
	}
	if err := d.installObject(ctx, "cert", n+".crt", leaf); err != nil {
		return fmt.Errorf("bigip: %w", err)
	}
	if len(chain) > 0 {
		if err := d.installObject(ctx, "cert", n+"-chain.crt", chain); err != nil {
			return fmt.Errorf("bigip: %w", err)
		}
	}
	if d.cfg.Profile != "" {
		ckc := map[string]string{"name": "default", "cert": "/Common/" + n + ".crt", "key": "/Common/" + n + ".key"}
		if len(chain) > 0 {
			ckc["chain"] = "/Common/" + n + "-chain.crt"
		}
		path := "/mgmt/tm/ltm/profile/client-ssl/" + url.PathEscape(tildePath(d.cfg.Profile))
		if err := d.api(ctx, http.MethodPatch, path, map[string]any{"certKeyChain": []any{ckc}}); err != nil {
			return fmt.Errorf("bigip: update profile %s: %w", d.cfg.Profile, err)
		}
	}
	if d.cfg.Save {
		if err := d.api(ctx, http.MethodPost, "/mgmt/tm/sys/config", map[string]string{"command": "save"}); err != nil {
			return fmt.Errorf("bigip: save configuration: %w", err)
		}
	}
	return nil
}

// tildePath turns /Common/name into ~Common~name, the form iControl REST uses
// in URLs.
func tildePath(p string) string {
	if len(p) > 0 && p[0] == '/' {
		out := []byte(p)
		for i := range out {
			if out[i] == '/' {
				out[i] = '~'
			}
		}
		return string(out)
	}
	return "~Common~" + p
}
