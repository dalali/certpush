// Package adguardhome installs a certificate on AdGuard Home through its
// HTTP API (Settings > Encryption): the certificate chain and key are sent
// as PEM text, checked with /control/tls/validate and saved with
// /control/tls/configure, which restarts AdGuard Home's HTTPS server (and
// DNS-over-TLS and DNS-over-QUIC, when on) with the new certificate.
//
// The other encryption settings are kept as they are. When encryption is
// off, certpush turns on HTTPS only (DNS-over-TLS and DNS-over-QUIC stay
// off), with the certificate's first name as the server name.
package adguardhome

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one AdGuard Home server.
type Config struct {
	// BaseURL is the web interface address, for example
	// http://192.168.1.2:3000 or https://dns.example.com.
	BaseURL string
	// Username and Password are the AdGuard Home login.
	Username string
	Password string
	// HTTPSPort is used when certpush turns encryption on; default 443.
	HTTPSPort int
	// HTTPSAddr is where AdGuard Home serves HTTPS, for verification;
	// default the BaseURL host and the HTTPS port.
	HTTPSAddr  string
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_ADGUARD_URL", "CERTPUSH_ADGUARD_USERNAME", "CERTPUSH_ADGUARD_PASSWORD",
	"CERTPUSH_ADGUARD_HTTPS_PORT (optional, default 443, used when turning encryption on)",
	"CERTPUSH_ADGUARD_HTTPS_ADDR (optional)", "CERTPUSH_ADGUARD_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_ADGUARD_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("adguardhome", "ADGUARD")
	c := Config{
		BaseURL:   r.Str("URL", true),
		Username:  r.Str("USERNAME", true),
		Password:  r.Str("PASSWORD", true),
		HTTPSAddr: r.Str("HTTPS_ADDR", false),
		Insecure:  r.Bool("INSECURE", false),
	}
	if p := r.Str("HTTPS_PORT", false); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return c, fmt.Errorf("adguardhome: %s must be a port number, not %q", r.Name("HTTPS_PORT"), p)
		}
		c.HTTPSPort = n
	}
	return c, r.Err()
}

// Device is an AdGuard Home server.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns an AdGuard Home device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("adguardhome", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("adguardhome: username and password are required")
	}
	if cfg.HTTPSPort == 0 {
		cfg.HTTPSPort = 443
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
func (d *Device) Name() string { return "adguardhome" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	if d.base.Scheme == "https" {
		return httpx.HostPort(d.base, "443")
	}
	return net.JoinHostPort(d.base.Hostname(), strconv.Itoa(d.cfg.HTTPSPort))
}

// tlsConfig is AdGuard Home's TlsConfig, with the fields certpush sends.
type tlsConfig struct {
	Enabled          bool   `json:"enabled"`
	ServerName       string `json:"server_name"`
	ForceHTTPS       bool   `json:"force_https"`
	PortHTTPS        int    `json:"port_https"`
	PortDNSOverTLS   int    `json:"port_dns_over_tls"`
	PortDNSOverQUIC  int    `json:"port_dns_over_quic"`
	ServePlainDNS    *bool  `json:"serve_plain_dns,omitempty"`
	CertificateChain string `json:"certificate_chain"`
	PrivateKey       string `json:"private_key"`
	CertificatePath  string `json:"certificate_path"`
	PrivateKeyPath   string `json:"private_key_path"`
	PrivateKeySaved  bool   `json:"private_key_saved"`
}

// tlsStatus is the part of AdGuard Home's answer certpush checks.
type tlsStatus struct {
	tlsConfig
	ValidCert         bool   `json:"valid_cert"`
	ValidChain        bool   `json:"valid_chain"`
	ValidKey          bool   `json:"valid_key"`
	ValidPair         bool   `json:"valid_pair"`
	WarningValidation string `json:"warning_validation"`
}

func (d *Device) api(ctx context.Context, method, path string, body, out any) error {
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(d.cfg.Username+":"+d.cfg.Password))
	return httpx.JSON(ctx, d.client, method, d.base.String()+"/control"+path, map[string]string{"Authorization": auth}, body, out)
}

// Install validates and saves the certificate and key.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("adguardhome: a private key is required")
	}
	leaf, err := certpush.LeafFromPEM(cert.CertPEM)
	if err != nil {
		return fmt.Errorf("adguardhome: %w", err)
	}
	var cur tlsStatus
	if err := d.api(ctx, http.MethodGet, "/tls/status", nil, &cur); err != nil {
		return fmt.Errorf("adguardhome: read encryption settings: %w", err)
	}
	cfg := cur.tlsConfig
	if !cfg.Enabled {
		cfg.Enabled = true
		cfg.PortHTTPS = d.cfg.HTTPSPort
		cfg.PortDNSOverTLS, cfg.PortDNSOverQUIC = 0, 0
		cfg.ForceHTTPS = false
	}
	if cfg.ServerName == "" {
		cfg.ServerName = firstName(leaf)
	}
	cfg.CertificateChain = base64.StdEncoding.EncodeToString(cert.FullChain())
	cfg.PrivateKey = base64.StdEncoding.EncodeToString(cert.KeyPEM)
	cfg.CertificatePath, cfg.PrivateKeyPath, cfg.PrivateKeySaved = "", "", false

	var v tlsStatus
	if err := d.api(ctx, http.MethodPost, "/tls/validate", cfg, &v); err != nil {
		return devmsg.Upload("adguardhome: validate certificate", err)
	}
	if !v.ValidCert || !v.ValidKey || !v.ValidPair {
		return fmt.Errorf("adguardhome: AdGuard Home refused the certificate (certificate valid %v, key valid %v, pair valid %v)",
			v.ValidCert, v.ValidKey, v.ValidPair)
	}
	return d.configure(ctx, cfg)
}

// configure only accepts a complete successful reply. A server restart can
// cut the connection after the save, but the interruption proves neither
// success nor failure and must not trigger a replay.
func (d *Device) configure(ctx context.Context, cfg tlsConfig) error {
	body, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("adguardhome: encode encryption settings: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+"/control/tls/configure", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if err := ctx.Err(); err != nil {
		return err
	}
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	unknown := func(err error) error {
		return fmt.Errorf("%w: %w", devmsg.Upload("adguardhome: save encryption settings was not confirmed; check which certificate is served before retrying", err), certpush.ErrOutcomeUnknown)
	}
	resp, err := client.Do(req)
	if err != nil {
		return unknown(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode >= 500 {
			return unknown(status)
		}
		return devmsg.Upload("adguardhome: save encryption settings", status)
	}
	// The reply may echo certificate material; discard it without logging.
	const maxReply = 8 << 20
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return unknown(err)
	}
	if n > maxReply {
		return unknown(fmt.Errorf("response exceeded size limit"))
	}
	return nil
}

func firstName(c *x509.Certificate) string {
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0]
	}
	return c.Subject.CommonName
}
