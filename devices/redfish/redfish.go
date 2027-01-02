// Package redfish installs HTTPS certificates on server BMCs through the
// standard DMTF Redfish CertificateService (DSP0268, DSP2059):
// CertificateService.GenerateCSR, then CertificateService.ReplaceCertificate.
//
// The BMC keeps its own private key. Dell iDRAC, Lenovo XClarity Controller
// and Supermicro BMCs document the standard service for their web server
// certificate. Vendor quirks handled here:
//
//   - Dell iDRAC: only the first AlternativeNames entry is used, so all names
//     go in one comma-separated entry; iDRAC8 and iDRAC9 up to 5.00.00 take
//     the action links as plain strings; iDRAC8 and iDRAC9 before 5.10.10
//     need an iDRAC reset before the new certificate is served.
//   - HPE iLO 5 and 6 keep the web server certificate only in the OEM
//     HpeHttpsCert resource, which iLO 7 also keeps, so the "ilo" vendor uses
//     HpeHttpsCert.GenerateCSR and HpeHttpsCert.ImportCertificate.
package redfish

import (
	"bytes"
	"context"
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
	"sync/atomic"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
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
	// Vendor selects vendor quirks: idrac, ilo, xcc, supermicro or empty.
	Vendor string
	// Reset says when to reset the BMC after the import so the new
	// certificate is served: "auto" (default; only where the vendor documents
	// that a reset is needed, today iDRAC8 and iDRAC9 before 5.10.10),
	// "always" or "never". iLO resets itself on import. Unless it is
	// "never", a BMC that still serves its old certificate after the verify
	// timeout is also reset once (ResetForNewCertificate).
	Reset string
	// LeafOnly opts in to one initial leaf PEM request, without a chain replay.
	LeafOnly bool
	// CSRWait is how long to wait for a CSR that the BMC generates in the
	// background (iLO). Default 10 minutes, as HPE documents.
	CSRWait    time.Duration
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
	EnvReset          = "CERTPUSH_REDFISH_RESET"
	EnvLeafOnly       = "CERTPUSH_REDFISH_LEAF_ONLY"
)

// ConfigFromEnv reads the CERTPUSH_REDFISH_* variables.
func ConfigFromEnv() (Config, error) {
	c := Config{
		BaseURL:        os.Getenv(EnvURL),
		Username:       os.Getenv(EnvUsername),
		Password:       os.Getenv(EnvPassword),
		CertCollection: os.Getenv(EnvCertCollection),
		CertURI:        os.Getenv(EnvCertURI),
		Reset:          os.Getenv(EnvReset),
	}
	if v := os.Getenv(EnvInsecure); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("redfish: %s: %w", EnvInsecure, err)
		}
		c.Insecure = b
	}
	if v := os.Getenv(EnvLeafOnly); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("redfish: %s must be boolean", EnvLeafOnly)
		}
		c.LeafOnly = b
	}
	var missing []string
	for _, kv := range [][2]string{{EnvURL, c.BaseURL}, {EnvUsername, c.Username}, {EnvPassword, c.Password}} {
		if kv[1] == "" {
			missing = append(missing, kv[0])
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
	// Publish immutable discovery snapshots. Concurrent first reads may
	// duplicate read-only requests; no caller waits on another's HTTP I/O.
	mgr atomic.Pointer[managerInfo]
	svc atomic.Pointer[certService]
	// pollEvery is how often to look for a background CSR (iLO).
	pollEvery time.Duration
}

var _ certpush.CSRDevice = (*Device)(nil)

// New returns a Redfish device.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("redfish: invalid URL %s", httpx.ShowURL(cfg.BaseURL))
	}
	name := cfg.Vendor
	if name == "" {
		name = "redfish"
	}
	if err := httpx.RequireHTTPS(name, u); err != nil {
		return nil, err
	}
	switch cfg.Reset {
	case "":
		cfg.Reset = "auto"
	case "auto", "always", "never":
	default:
		return nil, fmt.Errorf("redfish: reset must be auto, always or never, not %q", cfg.Reset)
	}
	if cfg.CSRWait == 0 {
		cfg.CSRWait = 10 * time.Minute
	}
	// Redirects to another scheme or host are refused, also for a caller's
	// own client: the login goes with every request.
	var client *http.Client
	if cfg.HTTPClient != nil {
		client = httpx.SameHostRedirects(cfg.HTTPClient)
	} else {
		client = httpx.Client(cfg.Insecure)
		client.Timeout = 60 * time.Second
	}
	return &Device{cfg: cfg, base: u, client: client, pollEvery: 15 * time.Second}, nil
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
	// Paths come from the BMC's own links (@odata.id, action targets). Only
	// a path on the BMC itself is followed, so the login goes nowhere else.
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return fmt.Errorf("redfish: %s: the BMC returned a link that isn't a path on itself", method)
	}
	target, err := url.Parse(d.base.String() + path)
	if err != nil || target.Scheme != d.base.Scheme || !strings.EqualFold(target.Host, d.base.Host) {
		return fmt.Errorf("redfish: %s: the BMC returned a link that isn't a path on itself", method)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), rdr)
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
		return &httpError{status: resp.StatusCode, msg: fmt.Sprintf("redfish: %s %s: HTTP %d: %s", method, path, resp.StatusCode, extractMessage(data)),
			// The path can come from the BMC (an action's target), so the
			// safe text names only the method and the status.
			safe: fmt.Sprintf("redfish: %s: HTTP %d", method, resp.StatusCode)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("redfish: %s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

type httpError struct {
	status int
	msg    string
	safe   string
}

func (e *httpError) Error() string { return e.msg }

// HTTPStatus lets devmsg.Upload report the status without the message.
func (e *httpError) HTTPStatus() int { return e.status }

// SafeError is the error without the device's message, for devmsg.Upload.
func (e *httpError) SafeError() string { return e.safe }

func isStatus(err error, code int) bool {
	var he *httpError
	return errors.As(err, &he) && he.status == code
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
			return devmsg.Short(e.Error.Extended[0].Message)
		}
		if e.Error.Message != "" {
			return devmsg.Short(e.Error.Message)
		}
	}
	return devmsg.Short(string(data))
}

// managerInfo is the part of the first Manager resource the provider uses.
type managerInfo struct {
	ID              string  `json:"@odata.id"`
	Model           string  `json:"Model"`
	FirmwareVersion string  `json:"FirmwareVersion"`
	NetworkProtocol odataID `json:"NetworkProtocol"`
	Actions         struct {
		Reset struct {
			Target string `json:"target"`
		} `json:"#Manager.Reset"`
	} `json:"Actions"`
	Oem struct {
		Hpe struct {
			Links struct {
				SecurityService odataID `json:"SecurityService"`
			} `json:"Links"`
		} `json:"Hpe"`
	} `json:"Oem"`
}

// manager reads the first manager (the BMC itself) and caches its first
// successful discovery.
func (d *Device) manager(ctx context.Context) (*managerInfo, error) {
	if m := d.mgr.Load(); m != nil {
		return m, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var managers struct {
		Members []odataID `json:"Members"`
	}
	if err := d.do(ctx, http.MethodGet, "/redfish/v1/Managers", nil, &managers); err != nil {
		return nil, err
	}
	if len(managers.Members) == 0 {
		return nil, errors.New("redfish: no managers found")
	}
	m := &managerInfo{}
	if err := d.do(ctx, http.MethodGet, managers.Members[0].ID, nil, m); err != nil {
		return nil, err
	}
	m.ID = managers.Members[0].ID
	d.mgr.CompareAndSwap(nil, m)
	return d.mgr.Load(), nil
}

// certService holds the action targets of /redfish/v1/CertificateService.
// DSP0266 says each action's "target" property gives the URI to POST to.
type certService struct {
	generateCSR       string
	replaceCert       string
	replaceActionInfo string
}

func (d *Device) certService(ctx context.Context) *certService {
	if svc := d.svc.Load(); svc != nil {
		return svc
	}
	svc := &certService{
		generateCSR: "/redfish/v1/CertificateService/Actions/CertificateService.GenerateCSR",
		replaceCert: "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate",
	}
	if ctx.Err() != nil {
		return svc
	}
	var cs struct {
		Actions struct {
			GenerateCSR struct {
				Target string `json:"target"`
			} `json:"#CertificateService.GenerateCSR"`
			Replace struct {
				Target     string `json:"target"`
				ActionInfo string `json:"@Redfish.ActionInfo"`
			} `json:"#CertificateService.ReplaceCertificate"`
		} `json:"Actions"`
	}
	// The fixed URIs above follow the DSP0266 action URI pattern; reading the
	// service only refines them, so a failure here isn't fatal.
	if d.do(ctx, http.MethodGet, "/redfish/v1/CertificateService", nil, &cs) == nil {
		if t := cs.Actions.GenerateCSR.Target; t != "" {
			svc.generateCSR = t
		}
		if t := cs.Actions.Replace.Target; t != "" {
			svc.replaceCert = t
		}
		svc.replaceActionInfo = cs.Actions.Replace.ActionInfo
	}
	// A canceled read may use the defaults for this call, but must not
	// publish them for future callers. Other failures retain the existing
	// default-cache behavior.
	if ctx.Err() == nil {
		d.svc.CompareAndSwap(nil, svc)
	}
	if cached := d.svc.Load(); cached != nil {
		return cached
	}
	return svc
}

// supportsPEMChain reports whether the ReplaceCertificate ActionInfo lists
// the PEMchain certificate type (Certificate v1_4_0 and later).
func (d *Device) supportsPEMChain(ctx context.Context) bool {
	info := d.certService(ctx).replaceActionInfo
	if info == "" {
		return false
	}
	var ai struct {
		Parameters []struct {
			Name            string   `json:"Name"`
			AllowableValues []string `json:"AllowableValues"`
		} `json:"Parameters"`
	}
	if d.do(ctx, http.MethodGet, info, nil, &ai) != nil {
		return false
	}
	for _, p := range ai.Parameters {
		if p.Name == "CertificateType" {
			for _, v := range p.AllowableValues {
				if v == "PEMchain" {
					return true
				}
			}
		}
	}
	return false
}

// usesOEM reports whether this device uses a vendor OEM certificate resource
// instead of the standard CertificateService.
func (d *Device) usesOEM() bool {
	return d.cfg.Vendor == "ilo" && d.cfg.CertCollection == "" && d.cfg.CertURI == ""
}

// certCollection finds the HTTPS certificate collection of the first manager.
func (d *Device) certCollection(ctx context.Context) (string, error) {
	if d.cfg.CertCollection != "" {
		return d.cfg.CertCollection, nil
	}
	mgr, err := d.manager(ctx)
	if err != nil {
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

// link returns a navigation link in the form the BMC accepts: an object
// with @odata.id, or a plain string on old iDRAC firmware.
func (d *Device) link(ctx context.Context, uri string) any {
	if d.cfg.Vendor == "idrac" {
		// A failed manager read falls back to the standard link form; the
		// request that uses it then reports any real problem.
		if q, _ := d.idracQuirks(ctx); q.stringLinks {
			return uri
		}
	}
	return odataID{ID: uri}
}

// GenerateCSR implements certpush.CSRDevice.
func (d *Device) GenerateCSR(ctx context.Context, r certpush.CSRRequest) ([]byte, error) {
	if r.CommonName == "" {
		return nil, errors.New("redfish: CSR needs a common name")
	}
	if d.usesOEM() {
		return d.iloGenerateCSR(ctx, r)
	}
	coll, err := d.certCollection(ctx)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"CertificateCollection": d.link(ctx, coll),
		"CommonName":            r.CommonName,
		// CertificateService v1_0_x requires these; empty values are rejected by some BMCs.
		"Country":            orDefault(r.Country, "US"),
		"State":              orDefault(r.State, "NA"),
		"City":               orDefault(r.City, "NA"),
		"Organization":       orDefault(r.Organization, "NA"),
		"OrganizationalUnit": orDefault(r.OrgUnit, "NA"),
	}
	if len(r.AlternativeNames) > 0 {
		if d.cfg.Vendor == "idrac" {
			// iDRAC uses only the first entry; Dell's own Ansible module
			// sends every name in one comma-separated entry.
			body["AlternativeNames"] = []string{strings.Join(r.AlternativeNames, ",")}
		} else {
			body["AlternativeNames"] = r.AlternativeNames
		}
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
	if err := d.do(ctx, http.MethodPost, d.certService(ctx).generateCSR, body, &resp); err != nil {
		return nil, err
	}
	if !strings.Contains(resp.CSRString, "CERTIFICATE REQUEST") {
		return nil, errors.New("redfish: GenerateCSR returned no CSR; some firmware generates it in the background, try again in a minute")
	}
	return []byte(resp.CSRString), nil
}

// ImportSigned implements certpush.CSRDevice.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	// Callers usually pass leaf and intermediates together in CertPEM with
	// ChainPEM empty; split them so the chain handling below sees the chain.
	cert.CertPEM, cert.ChainPEM = certpush.SplitLeaf(cert.FullChain())
	if d.usesOEM() {
		return d.iloImport(ctx, cert)
	}
	uri, err := d.certURI(ctx)
	if err != nil {
		return err
	}
	target := d.certService(ctx).replaceCert
	body := map[string]any{"CertificateUri": d.link(ctx, uri)}
	// Preserve advertised PEMchain, and the existing PEM compatibility
	// initial payload. Only a precise complete standard parameter-format
	// refusal of this exact chain permits one corrected leaf request.
	if d.cfg.LeafOnly {
		body["CertificateType"] = "PEM"
		body["CertificateString"] = string(cert.CertPEM)
		_, _, err = d.replaceCertificateAttempt(ctx, target, body)
	} else if d.supportsPEMChain(ctx) && len(cert.ChainPEM) > 0 {
		body["CertificateType"] = "PEMchain"
		body["CertificateString"] = string(cert.FullChain())
		_, _, err = d.replaceCertificateAttempt(ctx, target, body)
	} else {
		body["CertificateType"] = "PEM"
		body["CertificateString"] = string(cert.FullChain())
		var eligible bool
		_, eligible, err = d.replaceCertificateAttempt(ctx, target, body)
		if err != nil && eligible && len(cert.ChainPEM) > 0 {
			body["CertificateString"] = string(cert.CertPEM)
			if attempted, _, err2 := d.replaceCertificateAttempt(ctx, target, body); err2 != nil {
				return fallbackDiagnostic(attempted, err2)
			}
			err = nil
		}
	}
	if err != nil {
		return devmsg.Upload("redfish: replace certificate", err)
	}
	return d.resetIfNeeded(ctx)
}

// resetIfNeeded resets the BMC per the Reset setting.
func (d *Device) resetIfNeeded(ctx context.Context) error {
	switch d.cfg.Reset {
	case "never":
		return nil
	case "auto":
		if d.cfg.Vendor != "idrac" {
			return nil
		}
		// Without the manager we can't tell whether this iDRAC needs a reset
		// to use the new certificate, and the reset itself needs the manager
		// too, so report it rather than claim success.
		q, err := d.idracQuirks(ctx)
		if err != nil {
			return fmt.Errorf("redfish: certificate installed, but reading the iDRAC manager to decide on a reset failed (reset it yourself if it keeps serving the old certificate): %w", err)
		}
		if !q.needsReset {
			return nil
		}
	}
	if err := d.resetBMC(ctx); err != nil {
		return fmt.Errorf("redfish: certificate installed, but the BMC reset failed: %w", err)
	}
	return nil
}

// resetBMC sends the manager a graceful restart.
func (d *Device) resetBMC(ctx context.Context) error {
	mgr, err := d.manager(ctx)
	if err != nil {
		return err
	}
	target := mgr.Actions.Reset.Target
	if target == "" {
		target = mgr.ID + "/Actions/Manager.Reset"
	}
	return d.do(ctx, http.MethodPost, target, map[string]string{"ResetType": "GracefulRestart"}, nil)
}

var _ certpush.StaleResetter = (*Device)(nil)

// ResetForNewCertificate implements certpush.StaleResetter: iDRAC and iLO
// can accept a new certificate and keep serving the old one until the
// management controller restarts, so the renewal flow asks for a reset when
// the BMC still serves another certificate after the install. With
// CERTPUSH_REDFISH_RESET=never it returns certpush.ErrNotSupported.
func (d *Device) ResetForNewCertificate(ctx context.Context) error {
	if d.cfg.Reset == "never" {
		return certpush.ErrNotSupported
	}
	if err := d.resetBMC(ctx); err != nil {
		return fmt.Errorf("redfish: BMC reset: %w", err)
	}
	return nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
