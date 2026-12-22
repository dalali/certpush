// Package redfish installs HTTPS certificates on server BMCs through the
// standard DMTF Redfish CertificateService (DSP0268, DSP2059):
// CertificateService.GenerateCSR, then CertificateService.ReplaceCertificate.
//
// The BMC keeps its own private key. Dell iDRAC, HPE iLO, Lenovo XClarity
// Controller and Supermicro BMCs all document this service, with differences
// in which firmware versions implement it; see the README for the status of
// each.
package redfish

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
)

// Config holds the connection settings for one BMC.
type Config struct {
	// BaseURL is the BMC address, for example https://bmc01.example.com.
	BaseURL  string
	Username string
	Password string
	// Insecure skips TLS verification of the BMC. Usually needed the first
	// time, while the BMC still serves its factory self-signed certificate.
	Insecure bool
	// CertCollection overrides discovery of the HTTPS certificate collection,
	// for example /redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates.
	CertCollection string
	// CertURI overrides discovery of the certificate to replace, for example
	// /redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1.
	CertURI string
	// Vendor is informational: idrac, ilo, xcc, supermicro or empty.
	Vendor     string
	HTTPClient *http.Client
}

// Env variable names, in the style of lego's provider settings.
const (
	EnvURL            = "CERTPUSH_REDFISH_URL"
	EnvUsername       = "CERTPUSH_REDFISH_USERNAME"
	EnvPassword       = "CERTPUSH_REDFISH_PASSWORD"
	EnvInsecure       = "CERTPUSH_REDFISH_INSECURE"
	EnvCertCollection = "CERTPUSH_REDFISH_CERT_COLLECTION"
	EnvCertURI        = "CERTPUSH_REDFISH_CERT_URI"
)

// ConfigFromEnv reads the CERTPUSH_REDFISH_* variables.
func ConfigFromEnv() (Config, error) {
	c := Config{
		BaseURL:        os.Getenv(EnvURL),
		Username:       os.Getenv(EnvUsername),
		Password:       os.Getenv(EnvPassword),
		CertCollection: os.Getenv(EnvCertCollection),
		CertURI:        os.Getenv(EnvCertURI),
	}
	if v := os.Getenv(EnvInsecure); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("redfish: %s: %w", EnvInsecure, err)
		}
		c.Insecure = b
	}
	var missing []string
	for name, v := range map[string]string{EnvURL: c.BaseURL, EnvUsername: c.Username, EnvPassword: c.Password} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("redfish: missing settings: %s", strings.Join(missing, ", "))
	}
	return c, nil
}

// Device is a Redfish BMC.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.CSRDevice = (*Device)(nil)

// New returns a Redfish device.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("redfish: invalid URL %q", cfg.BaseURL)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.Insecure}, //nolint:gosec // opt-in for factory certs
			},
		}
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string {
	if d.cfg.Vendor != "" {
		return d.cfg.Vendor
	}
	return "redfish"
}

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.base.Port() != "" {
		return d.base.Host
	}
	return net.JoinHostPort(d.base.Hostname(), "443")
}

type odataID struct {
	ID string `json:"@odata.id"`
}

func (d *Device) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.base.String()+path, rdr)
	if err != nil {
		return err
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("redfish: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("redfish: %s %s: HTTP %d: %s", method, path, resp.StatusCode, extractMessage(data))
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("redfish: %s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

// extractMessage pulls the human-readable message out of a Redfish error body.
func extractMessage(data []byte) string {
	var e struct {
		Error struct {
			Message  string `json:"message"`
			Extended []struct {
				Message string `json:"Message"`
			} `json:"@Message.ExtendedInfo"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &e) == nil {
		if len(e.Error.Extended) > 0 && e.Error.Extended[0].Message != "" {
			return e.Error.Extended[0].Message
		}
		if e.Error.Message != "" {
			return e.Error.Message
		}
	}
	s := strings.TrimSpace(string(data))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// certCollection finds the HTTPS certificate collection of the first manager.
func (d *Device) certCollection(ctx context.Context) (string, error) {
	if d.cfg.CertCollection != "" {
		return d.cfg.CertCollection, nil
	}
	var managers struct {
		Members []odataID `json:"Members"`
	}
	if err := d.do(ctx, http.MethodGet, "/redfish/v1/Managers", nil, &managers); err != nil {
		return "", err
	}
	if len(managers.Members) == 0 {
		return "", errors.New("redfish: no managers found")
	}
	var mgr struct {
		NetworkProtocol odataID `json:"NetworkProtocol"`
	}
	if err := d.do(ctx, http.MethodGet, managers.Members[0].ID, nil, &mgr); err != nil {
		return "", err
	}
	if mgr.NetworkProtocol.ID == "" {
		return "", errors.New("redfish: manager has no NetworkProtocol; set the certificate collection by hand")
	}
	var np struct {
		HTTPS struct {
			Certificates odataID `json:"Certificates"`
		} `json:"HTTPS"`
	}
	if err := d.do(ctx, http.MethodGet, mgr.NetworkProtocol.ID, nil, &np); err != nil {
		return "", err
	}
	if np.HTTPS.Certificates.ID == "" {
		return "", errors.New("redfish: NetworkProtocol has no HTTPS.Certificates; this firmware may not support the standard CertificateService, set the certificate collection by hand")
	}
	return np.HTTPS.Certificates.ID, nil
}

func (d *Device) certURI(ctx context.Context) (string, error) {
	if d.cfg.CertURI != "" {
		return d.cfg.CertURI, nil
	}
	coll, err := d.certCollection(ctx)
	if err != nil {
		return "", err
	}
	var c struct {
		Members []odataID `json:"Members"`
	}
	if err := d.do(ctx, http.MethodGet, coll, nil, &c); err != nil {
		return "", err
	}
	if len(c.Members) == 0 {
		return "", fmt.Errorf("redfish: %s is empty; nothing to replace", coll)
	}
	return c.Members[0].ID, nil
}

// GenerateCSR implements certpush.CSRDevice.
func (d *Device) GenerateCSR(ctx context.Context, r certpush.CSRRequest) ([]byte, error) {
	if r.CommonName == "" {
		return nil, errors.New("redfish: CSR needs a common name")
	}
	coll, err := d.certCollection(ctx)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"CertificateCollection": odataID{ID: coll},
		"CommonName":            r.CommonName,
		// Older schema versions require these; empty values are rejected by some BMCs.
		"Country":            orDefault(r.Country, "US"),
		"State":              orDefault(r.State, "NA"),
		"City":               orDefault(r.City, "NA"),
		"Organization":       orDefault(r.Organization, "NA"),
		"OrganizationalUnit": orDefault(r.OrgUnit, "NA"),
	}
	if len(r.AlternativeNames) > 0 {
		body["AlternativeNames"] = r.AlternativeNames
	}
	if r.KeyAlgorithm != "" {
		body["KeyPairAlgorithm"] = r.KeyAlgorithm
	}
	if r.KeyBitLength > 0 {
		body["KeyBitLength"] = r.KeyBitLength
	}
	var resp struct {
		CSRString string `json:"CSRString"`
	}
	if err := d.do(ctx, http.MethodPost, "/redfish/v1/CertificateService/Actions/CertificateService.GenerateCSR", body, &resp); err != nil {
		return nil, err
	}
	if !strings.Contains(resp.CSRString, "CERTIFICATE REQUEST") {
		return nil, errors.New("redfish: GenerateCSR returned no CSR; some firmware generates it in the background, try again in a minute")
	}
	return []byte(resp.CSRString), nil
}

// ImportSigned implements certpush.CSRDevice.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	uri, err := d.certURI(ctx)
	if err != nil {
		return err
	}
	body := map[string]any{
		"CertificateUri":    odataID{ID: uri},
		"CertificateString": string(cert.FullChain()),
		"CertificateType":   "PEM",
	}
	return d.do(ctx, http.MethodPost, "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate", body, nil)
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
