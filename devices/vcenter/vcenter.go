// Package vcenter replaces the vCenter Server machine SSL certificate through
// the vSphere Automation REST API (vSphere 7.0 Update 2 and later):
// POST /api/session to log in, then
// PUT /api/vcenter/certificate-management/vcenter/tls.
//
// vCenter restarts its services after the change; it can take several minutes
// before it serves the new certificate, so give 'verify' a long timeout.
//
// vCenter takes RSA keys only (PKCS#1 or PKCS#8, 2048 to 8192 bits), so
// issue the certificate with an RSA key, for example lego --key-type rsa2048.
package vcenter

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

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
	settle      time.Duration // how long the services get to come back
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
	if cfg.settle <= 0 {
		cfg.settle = 10 * time.Minute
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
	if err := checkKey(cert.KeyPEM); err != nil {
		return err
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
		err = fmt.Errorf("vcenter: replace certificate: %w", err)
		if maybeReplaced(err) && ctx.Err() == nil {
			return d.waitServed(ctx, leaf, err)
		}
		return err
	}
	return nil
}

// maybeReplaced reports whether vCenter may have replaced the certificate
// although the call failed: the services that answer it restart and can drop
// the connection, and some 8.0 releases answer HTTP 500 because they
// couldn't tell the appliance management service (APPLMGMT), with the new
// certificate in place. https://knowledge.broadcom.com/external/article/392844
func maybeReplaced(err error) bool {
	var se *httpx.StatusError
	if errors.As(err, &se) {
		return se.Code == http.StatusInternalServerError && strings.Contains(se.Body, "APPLMGMT")
	}
	return httpx.ConnectionDropped(err)
}

// waitServed waits for vCenter to serve leaf, and gives up with the error of
// the call when it doesn't.
func (d *Device) waitServed(ctx context.Context, leafPEM []byte, failed error) error {
	leaf, err := certpush.LeafFromPEM(leafPEM)
	if err != nil {
		return failed
	}
	ctx, cancel := context.WithTimeout(ctx, d.cfg.settle)
	defer cancel()
	for {
		c, err := certpush.Served(ctx, d.Address(), d.base.Hostname())
		if err == nil && c.Equal(leaf) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (and vCenter still doesn't serve the new certificate)", failed)
		case <-time.After(d.cfg.settle / 60):
		}
	}
}

// checkKey enforces vSphere's certificate requirements for the key: "VMware
// supports PKCS8 and PKCS1 (RSA keys)", "2048 bits (minimum) to 8192 bits
// (maximum)". Checking first gives a clear error instead of a failed replace.
func checkKey(keyPEM []byte) error {
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return fmt.Errorf("vcenter: private key is not PEM")
	}
	var key any
	var err error
	switch b.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	default:
		return fmt.Errorf("vcenter: vCenter needs an RSA key in PKCS#1 or PKCS#8 PEM, got %q (issue the certificate with an RSA key, e.g. lego --key-type rsa2048)", b.Type)
	}
	if err != nil {
		return fmt.Errorf("vcenter: private key: %w", err)
	}
	rk, ok := key.(*rsa.PrivateKey)
	if !ok {
		return fmt.Errorf("vcenter: vCenter needs an RSA key, got %T (issue the certificate with an RSA key, e.g. lego --key-type rsa2048)", key)
	}
	if n := rk.N.BitLen(); n < 2048 || n > 8192 {
		return fmt.Errorf("vcenter: vCenter needs an RSA key of 2048 to 8192 bits, got %d", n)
	}
	return nil
}
