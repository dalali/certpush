// Package imperva uploads a supplied TLS certificate to one existing Cloud WAF
// site. It does not change DNS, onboard sites, or alter traffic policy.
package imperva

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
)

const (
	uploadURL = "https://my.imperva.com/api/prov/v1/sites/customCertificate/upload"
	maxPEM    = 1 << 20
	maxReply  = 32 << 10
)

var hostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type Config struct {
	APIID, APIKey, SiteID string
	// Host is an existing DNS hostname served by this site, not the API hostname.
	Host string
}

var EnvVars = []string{
	"CERTPUSH_IMPERVA_API_ID", "CERTPUSH_IMPERVA_API_KEY",
	"CERTPUSH_IMPERVA_SITE_ID", "CERTPUSH_IMPERVA_HOST",
}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("imperva", "IMPERVA")
	c := Config{APIID: r.Str("API_ID", true), APIKey: r.Str("API_KEY", true), SiteID: r.Str("SITE_ID", true), Host: r.Str("HOST", true)}
	return c, r.Err()
}

type Device struct {
	cfg      Config
	endpoint string
	client   *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

func New(c Config) (*Device, error) {
	id, err := strconv.ParseUint(c.SiteID, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != c.SiteID {
		return nil, errors.New("imperva: positive decimal site ID required")
	}
	if c.APIID == "" || c.APIKey == "" || len(c.APIID) > 128 || len(c.APIKey) > 4096 ||
		strings.ContainsAny(c.APIID+c.APIKey, " \r\n\t") {
		return nil, errors.New("imperva: valid API credentials required")
	}
	c.Host = strings.ToLower(strings.TrimSuffix(c.Host, "."))
	if len(c.Host) > 253 || !strings.Contains(c.Host, ".") || net.ParseIP(c.Host) != nil {
		return nil, errors.New("imperva: existing site DNS hostname required")
	}
	for _, label := range strings.Split(c.Host, ".") {
		if !hostname.MatchString(label) {
			return nil, errors.New("imperva: invalid site hostname")
		}
	}
	return &Device{cfg: c, endpoint: uploadURL, client: &http.Client{
		Timeout: 45 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (*Device) Name() string      { return "imperva" }
func (d *Device) Address() string { return net.JoinHostPort(d.cfg.Host, "443") }

// decodeChain accepts only PEM certificates and checks leaf-first ordering.
func decodeChain(data []byte) (*x509.Certificate, error) {
	var leaf, previous *x509.Certificate
	for data = bytes.TrimSpace(data); len(data) != 0; data = bytes.TrimSpace(data) {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("imperva: expected a leaf-first PEM certificate bundle")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("imperva: invalid certificate PEM")
		}
		next, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("imperva: invalid X.509 certificate")
		}
		if leaf == nil {
			leaf = next
		} else if !bytes.Equal(previous.RawIssuer, next.RawSubject) || previous.CheckSignatureFrom(next) != nil {
			return nil, errors.New("imperva: certificates are not in leaf-first issuer order")
		}
		previous, data = next, rest
	}
	if leaf == nil || leaf.IsCA {
		return nil, errors.New("imperva: a site leaf certificate is required")
	}
	return leaf, nil
}

// Install submits a single custom certificate update. The API response is not
// proof that the new leaf has propagated to all WAF edges.
//
// API: https://my.imperva.com/api/docs/v1/
// Payload options: https://registry.terraform.io/providers/imperva/incapsula/latest/docs/resources/custom_certificate
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	full := cert.FullChain()
	if len(full) == 0 || len(full) > maxPEM || len(cert.KeyPEM) > maxPEM-len(full) {
		return errors.New("imperva: absent or oversized PEM bundle")
	}
	leaf, err := decodeChain(full)
	if err != nil {
		return err
	}
	if _, err := tls.X509KeyPair(full, cert.KeyPEM); err != nil {
		return errors.New("imperva: a matching PEM key and certificate are required")
	}
	if leaf.VerifyHostname(d.cfg.Host) != nil {
		return errors.New("imperva: certificate does not cover the configured site hostname")
	}
	kind := ""
	switch leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		kind = "RSA"
	case *ecdsa.PublicKey:
		kind = "ECC"
	default:
		return errors.New("imperva: only RSA and ECDSA site certificates are supported")
	}

	fields := url.Values{
		"site_id":     {d.cfg.SiteID},
		"certificate": {base64.StdEncoding.EncodeToString(full)},
		"private_key": {base64.StdEncoding.EncodeToString(cert.KeyPEM)}, "auth_type": {kind},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint, strings.NewReader(fields.Encode()))
	if err != nil {
		return errors.New("imperva: could not construct certificate request")
	}
	req.GetBody = nil // a lost response is not a reason to repeat a write
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-Id", d.cfg.APIID)
	req.Header.Set("X-API-Key", d.cfg.APIKey)
	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("imperva: upload outcome unknown: %w", ctx.Err())
		}
		return errors.New("imperva: upload response unavailable; check the existing site before retrying")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("imperva: upload returned HTTP %d; check the existing site before retrying", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	var result struct {
		Res *int `json:"res"`
	}
	if err != nil || len(raw) > maxReply || json.Unmarshal(raw, &result) != nil || result.Res == nil {
		return errors.New("imperva: invalid upload response; check the existing site before retrying")
	}
	if *result.Res != 0 {
		return fmt.Errorf("imperva: service rejected the upload (result %d)", *result.Res)
	}
	return nil
}
