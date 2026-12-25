// Package netscaler installs a certificate on a NetScaler ADC (formerly
// Citrix ADC) through the NITRO REST API: it uploads the certificate bundle
// and key to /nsconfig/ssl, updates (or on the first run creates) a
// certificate-key pair, and saves the configuration.
//
// Virtual servers bound to the certificate-key pair serve the new
// certificate as soon as it is updated.
//
// NITRO's update action takes no "bundle" option, so intermediates in the
// certificate file are not re-read on update. certpush therefore uploads
// only the server certificate, adds each intermediate as its own CA
// certificate-key pair (named certpush-ic-<fingerprint>), and links the
// chain, relinking when the issuer changes (Let's Encrypt rotates its
// intermediates).
package netscaler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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
	// Save saves the running configuration afterwards. ConfigFromEnv defaults
	// it to true; callers of New must set it, since false leaves the change
	// unsaved and lost on reboot.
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
	} else {
		// A caller's own client gets the same rule on redirects.
		client = httpx.SameHostRedirects(client)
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
	return d.call(ctx, method, path, body, nil)
}

func (d *Device) call(ctx context.Context, method, path string, body, out any) error {
	h := map[string]string{"X-NITRO-USER": d.cfg.Username, "X-NITRO-PASS": d.cfg.Password}
	return httpx.JSON(ctx, d.client, method, d.base.String()+"/nitro/v1/config"+path, h, body, out)
}

type certKey struct {
	CertKey  string `json:"certkey"`
	LinkName string `json:"linkcertkeyname"`
}

// getCertKey returns the certificate-key pair, or nil when it doesn't exist
// (NITRO answers 404, or 599 with errorcode 1540 or 258, "No such resource").
func (d *Device) getCertKey(ctx context.Context, name string) (*certKey, error) {
	var out struct {
		SSLCertKey []certKey `json:"sslcertkey"`
	}
	if err := d.call(ctx, http.MethodGet, "/sslcertkey/"+url.PathEscape(name), nil, &out); err != nil {
		var se *httpx.StatusError
		if errors.As(err, &se) && (se.Code == http.StatusNotFound || se.Code == 599 && isMissing(nitroErrorCode(se.Body))) {
			return nil, nil
		}
		return nil, err
	}
	if len(out.SSLCertKey) == 0 {
		return &certKey{CertKey: name}, nil
	}
	return &out.SSLCertKey[0], nil
}

// isMissing reports whether a NITRO error code means "no such object":
// 1540 ("Certificate key pair does not exist") or 258 ("No such resource").
func isMissing(code int) bool { return code == 1540 || code == 258 }

// nitroErrorCode reads errorcode from a NITRO error answer, or 0. NITRO
// answers 599 for many errors; only isMissing's codes mean "does not exist".
func nitroErrorCode(body string) int {
	var e struct {
		ErrorCode int `json:"errorcode"`
	}
	if json.Unmarshal([]byte(body), &e) != nil {
		return 0
	}
	return e.ErrorCode
}

// link makes from's issuer certificate-key pair to, unlinking an older one.
func (d *Device) link(ctx context.Context, from, to string) error {
	ck, err := d.getCertKey(ctx, from)
	if err != nil {
		return fmt.Errorf("look up %s: %w", from, err)
	}
	if ck != nil && ck.LinkName == to {
		return nil
	}
	if ck != nil && ck.LinkName != "" {
		if err := d.api(ctx, http.MethodPost, "/sslcertkey?action=unlink", map[string]any{"sslcertkey": map[string]string{"certkey": from}}); err != nil {
			return fmt.Errorf("unlink %s from %s: %w", from, ck.LinkName, err)
		}
	}
	if err := d.api(ctx, http.MethodPost, "/sslcertkey?action=link", map[string]any{"sslcertkey": map[string]string{
		"certkey": from, "linkcertkeyname": to}}); err != nil {
		return fmt.Errorf("link %s to %s: %w", from, to, err)
	}
	return nil
}

// linkChain adds each intermediate as a CA certificate-key pair (once) and
// links server -> intermediate 1 -> intermediate 2 ...
func (d *Device) linkChain(ctx context.Context, chain []byte, stamp string) error {
	prev := d.cfg.CertKey
	rest := chain
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		sum := sha256.Sum256(b.Bytes)
		name := "certpush-ic-" + hex.EncodeToString(sum[:6])
		ck, err := d.getCertKey(ctx, name)
		if err != nil {
			return fmt.Errorf("look up %s: %w", name, err)
		}
		if ck == nil {
			file := name + "-" + stamp + ".crt"
			if err := d.upload(ctx, file, pem.EncodeToMemory(b)); err != nil {
				return fmt.Errorf("upload %s: %w", file, err)
			}
			if err := d.api(ctx, http.MethodPost, "/sslcertkey", map[string]any{"sslcertkey": map[string]string{
				"certkey": name, "cert": file}}); err != nil {
				return fmt.Errorf("add %s: %w", name, err)
			}
		}
		if err := d.link(ctx, prev, name); err != nil {
			return err
		}
		prev = name
	}
}

func (d *Device) upload(ctx context.Context, name string, data []byte) error {
	return d.api(ctx, http.MethodPost, "/systemfile", map[string]any{"systemfile": map[string]string{
		"filename":     name,
		"filelocation": "/nsconfig/ssl",
		"filecontent":  base64.StdEncoding.EncodeToString(data),
		"fileencoding": "BASE64",
	}})
}

// Install uploads the files, points the certificate-key pair at them and
// links the intermediates.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("netscaler: a private key is required")
	}
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	stamp := httpx.Stamp(d.cfg.now())
	crt, key := d.cfg.CertKey+"-"+stamp+".crt", d.cfg.CertKey+"-"+stamp+".key"
	if err := d.upload(ctx, crt, leaf); err != nil {
		return devmsg.Upload("netscaler: upload "+crt, err)
	}
	if err := d.upload(ctx, key, cert.KeyPEM); err != nil {
		return devmsg.Upload("netscaler: upload "+key, err)
	}
	existing, err := d.getCertKey(ctx, d.cfg.CertKey)
	if err != nil {
		return fmt.Errorf("netscaler: look up %s: %w", d.cfg.CertKey, err)
	}
	if existing != nil {
		err := d.api(ctx, http.MethodPost, "/sslcertkey?action=update", map[string]any{"sslcertkey": map[string]any{
			"certkey": d.cfg.CertKey, "cert": crt, "key": key, "nodomaincheck": true,
		}})
		if err != nil {
			return fmt.Errorf("netscaler: update %s: %w", d.cfg.CertKey, err)
		}
	} else {
		err := d.api(ctx, http.MethodPost, "/sslcertkey", map[string]any{"sslcertkey": map[string]any{
			"certkey": d.cfg.CertKey, "cert": crt, "key": key,
		}})
		if err != nil {
			return fmt.Errorf("netscaler: create %s: %w", d.cfg.CertKey, err)
		}
	}
	if err := d.linkChain(ctx, chain, stamp); err != nil {
		return fmt.Errorf("netscaler: %s is updated but its chain is not: %w", d.cfg.CertKey, err)
	}
	if d.cfg.Save {
		if err := d.api(ctx, http.MethodPost, "/nsconfig?action=save", map[string]any{"nsconfig": map[string]any{}}); err != nil {
			return fmt.Errorf("netscaler: save configuration: %w", err)
		}
	}
	return nil
}
