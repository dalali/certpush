// Package eaton renews the web server certificate of an Eaton Gigabit
// Network Card (Network-M2, part NETWORK-M2) through the card's REST API
// (/rest/mbdetnrs/1.0).
//
// The card keeps its own private key: Eaton's user guide offers only two
// local certificate actions, making a CSR and importing a certificate, and
// the import works only after the card has made a CSR. A key can't be
// uploaded.
// So this is a CSR device:
//
//  1. POST /rest/mbdetnrs/1.0/oauth2/token with username, password,
//     "grant_type":"password" and "scope":"GUIAccess"; the answer's
//     access_token is sent as "Authorization: Bearer ..." from then on.
//  2. GET .../managers/1/certificatesManager/services/webserver for the
//     action links of the web server certificate (falling back to the
//     documented paths below).
//  3. POST .../services/webserver/serverAuthentication/csr/actions/generate:
//     the card makes a new key and returns its CSR. By default the body is
//     {"cacbCompliance": true}, which keeps the card's IP address out of the
//     CSR; set
//     CERTPUSH_EATON_CABF_COMPLIANCE=false to send the documented empty
//     request instead.
//  4. The CA signs the CSR.
//  5. POST .../services/webserver/serverAuthentication/certificate/actions/import
//     with {"certificate": "<PEM>", "format": "PEM"}. Send the full chain
//     once, or explicitly choose leaf-only compatibility mode before the
//     call. A generic refusal does not identify a chain-specific problem.
//     The web server then
//     switches to the imported certificate by itself, without a reboot
//     (FoxDenHome's devicecert.py waits up to five minutes for it).
//  6. DELETE /rest/mbdetnrs/1.0/oauth2/token ends the session.
//
// Nothing is revoked or deleted. A lost mutation reply leaves the result
// uncertain; do not generate another CSR or repeat an import blindly.
//
// The card serves the certificate without its intermediates, so browsers
// that don't already have the intermediate may not trust it.
//
// Supported: Network-M2 firmware with the certificate manager (documented in
// the 2.0.x user guide; Eaton's REST API documentation has listed these
// endpoints since its 2019 edition). Network-M3 (firmware 3.x) uses
// the same mbdetnrs data model and is expected to work, but no Network-M3
// certificate documentation was available to confirm it. The user needs the
// Administrator profile.
//
// Sources:
//   - Eaton Network-M2 REST API (Postman): https://documenter.getpostman.com/view/7058770/2sAYBSjt7J
//     (earlier edition https://documenter.getpostman.com/view/7058770/S1EQTJ3z)
//   - Network-M2 user guide, 3.7.7 Certificate and 7.7.21 certificates CLI:
//     https://www.eaton.com/content/dam/eaton/products/backup-power-ups-surge-it-power-distribution/power-management-software-connectivity/UPS_Network_Management_Card_Network-M2_User_Guide_2-0-5.pdf
//   - Open-source tools compared: FoxDenHome/core nix/packages/devicecert/devicecert.py
//     (CSR, lego, import, cacbCompliance) and the EatonM2Management PowerShell
//     module (Get-M2WebCertSigningRequest, Import-M2WebCert).
package eaton

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Documented API paths.
const (
	apiRoot         = "/rest/mbdetnrs/1.0"
	tokenPath       = apiRoot + "/oauth2/token"
	webserverPath   = apiRoot + "/managers/1/certificatesManager/services/webserver"
	csrGeneratePath = webserverPath + "/serverAuthentication/csr/actions/generate"
	importPath      = webserverPath + "/serverAuthentication/certificate/actions/import"
)

// Config holds the settings for one card.
type Config struct {
	// BaseURL is the card's address, for example https://ups01.example.com.
	BaseURL  string
	Username string
	Password string
	// CABFCompliance asks the card for a CSR without its IP address
	// ({"cacbCompliance": true}). ConfigFromEnv
	// defaults it to true; callers of New must set it, since false asks for a
	// CSR that may include the IP address.
	CABFCompliance bool
	// LeafOnly explicitly sends only the leaf for firmware known not to
	// accept a chain. It does not enable an automatic fallback/replay.
	LeafOnly   bool
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_EATON_URL", "CERTPUSH_EATON_USERNAME", "CERTPUSH_EATON_PASSWORD",
	"CERTPUSH_EATON_CABF_COMPLIANCE (optional, default true)", "CERTPUSH_EATON_LEAF_ONLY (optional, default false)", "CERTPUSH_EATON_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_EATON_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("eaton", "EATON")
	c := Config{
		BaseURL:        r.Str("URL", true),
		Username:       r.Str("USERNAME", true),
		Password:       r.Str("PASSWORD", true),
		CABFCompliance: r.Bool("CABF_COMPLIANCE", true),
		LeafOnly:       r.Bool("LEAF_ONLY", false),
		Insecure:       r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is an Eaton Network-M2 card.
type Device struct {
	cfg           Config
	base          *url.URL
	client        *http.Client
	mu            sync.Mutex
	pending       *x509.CertificateRequest
	pendingNames  []string
	needsValidCSR bool
}

var _ certpush.CSRDevice = (*Device)(nil)

// New returns an Eaton card device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("eaton", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if err := httpx.RequireHTTPS("eaton", u); err != nil {
		return nil, err
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("eaton: username and password are required")
	}
	// The login request carries the password in its body, and Go resends a
	// body on a 307 or 308 redirect: redirects to another host or scheme are
	// refused, also for a caller's own client.
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	} else {
		client = httpx.SameHostRedirects(client)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "eaton" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

// session is one logged-in API session.
type session struct {
	d     *Device
	token string
}

// login gets a bearer token. A wrong password is HTTP 401 with
// {"classCode":1,"errorCode":200}.
func (d *Device) login(ctx context.Context) (*session, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	body, e := json.Marshal(map[string]string{"username": d.cfg.Username, "password": d.cfg.Password, "grant_type": "password", "scope": "GUIAccess"})
	if e != nil {
		return nil, devmsg.Own("eaton: could not encode login")
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+tokenPath, bytes.NewReader(body))
	if e != nil {
		return nil, devmsg.Own("eaton: could not construct login")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	raw, e := d.do(ctx, req, "login", readOnly)
	if e != nil {
		var status *httpx.StatusError
		if errors.As(e, &status) && status.Code == http.StatusUnauthorized {
			return nil, fmt.Errorf("eaton: login refused (wrong user name or password?): %w", e)
		}
		return nil, e
	}
	var token, tokenType string
	var flags receiptFlags
	valid := scanObject(raw, func(key string, v json.RawMessage) {
		switch key {
		case "ACCESS_TOKEN":
			if json.Unmarshal(v, &token) != nil {
				flags.invalid = true
			}
		case "TOKEN_TYPE":
			if json.Unmarshal(v, &tokenType) != nil {
				flags.invalid = true
			}
		default:
			flags.field(key, v)
		}
	})
	if !valid || !uniqueObject(raw) || !flags.valid() || nestedRefusal(raw) || token == "" || strings.IndexFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 ||
		(tokenType != "" && !strings.EqualFold(tokenType, "Bearer")) {
		return nil, devmsg.Own("eaton: invalid login receipt")
	}
	return &session{d: d, token: token}, nil
}

// logout ends the session; errors don't matter, the token expires anyway.
func (s *session) logout(ctx context.Context) {
	// Give best-effort cleanup its own bounded lifetime even when the
	// caller has canceled or supplied a client with no timeout.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cleanup, http.MethodDelete, s.d.base.String()+tokenPath, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	_, _ = s.d.do(cleanup, req, "logout", readOnly)
}

// call sends a request with the bearer token and returns the raw answer.
// body nil sends no body.
func (s *session) call(ctx context.Context, method, path string, body any) ([]byte, error) {
	var rd *bytes.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return nil, devmsg.Own("eaton: could not encode API request")
		}
		rd = bytes.NewReader(b)
	}
	var req *http.Request
	var e error
	if rd != nil {
		req, e = http.NewRequestWithContext(ctx, method, s.d.base.String()+path, rd)
	} else {
		req, e = http.NewRequestWithContext(ctx, method, s.d.base.String()+path, nil)
	}
	if e != nil {
		return nil, devmsg.Own("eaton: could not construct API request")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.token)
	kind, op := readOnly, "read web server certificate service"
	if method == http.MethodPost {
		switch path {
		case csrGeneratePath:
			kind, op = generateCSR, "generate CSR"
		case importPath:
			kind, op = importSigned, "import certificate"
		default:
			return nil, devmsg.Own("eaton: unsupported certificate action path")
		}
	}
	return s.d.do(ctx, req, op, kind)
}

// links are the action paths of the web server certificate.
type links struct {
	generate string
	imp      string
}

// actionLinks reads the action links from the webserver resource, for
// example {"serverAuthentication":{"csr":{"actions":{"#generate":"/rest/..."}},
// "certificate":{"actions":{"#import":"/rest/..."}}}}. Missing links fall
// back to the documented paths.
func (s *session) actionLinks(ctx context.Context) (links, error) {
	l := links{generate: csrGeneratePath, imp: importPath}
	raw, err := s.call(ctx, http.MethodGet, webserverPath, nil)
	if err != nil {
		var se *httpx.StatusError
		if errors.As(err, &se) && (se.Code == http.StatusNotFound || se.Code == http.StatusMethodNotAllowed) {
			return l, nil
		}
		return l, fmt.Errorf("eaton: read web server certificate service: %w", err)
	}
	var ws struct {
		ServerAuthentication struct {
			CSR struct {
				Actions map[string]json.RawMessage `json:"actions"`
			} `json:"csr"`
			Certificate struct {
				Actions map[string]json.RawMessage `json:"actions"`
			} `json:"certificate"`
		} `json:"serverAuthentication"`
	}
	var flags receiptFlags
	valid := scanObject(raw, flags.field)
	if !valid || !uniqueObject(raw) || !flags.valid() || nestedRefusal(raw) || json.Unmarshal(raw, &ws) != nil {
		return l, devmsg.Own("eaton: invalid web server certificate service response")
	}
	if !s.d.validAction(ws.ServerAuthentication.CSR.Actions, "#generate", csrGeneratePath) {
		return l, devmsg.Own("eaton: unexpected advertised CSR action")
	}
	if !s.d.validAction(ws.ServerAuthentication.Certificate.Actions, "#import", importPath) {
		return l, devmsg.Own("eaton: unexpected advertised certificate import action")
	}
	return l, nil
}

// The action can be omitted (documented path) or explicitly advertise the
// expected path. A foreign host is ignored as before; malformed local data
// must not silently authorize a mutation.
func (d *Device) validAction(actions map[string]json.RawMessage, key, expected string) bool {
	for name, raw := range actions {
		if !strings.EqualFold(name, key) {
			continue
		}
		var link string
		if json.Unmarshal(raw, &link) != nil || link == "" {
			return false
		}
		u, err := url.Parse(link)
		if err != nil || u.User != nil || u.Opaque != "" {
			return false
		}
		if u.Host != "" && !strings.EqualFold(u.Host, d.base.Host) {
			return true
		}
		return d.localPath(link) == expected
	}
	return true
}

// Discovery can contain arbitrary resource metadata, but never act when a
// nested explicit error field contradicts the available action links.
func nestedRefusal(raw []byte) bool {
	var value any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&value) != nil {
		return true
	}
	var invalid func(any) bool
	invalid = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				switch strings.ToUpper(k) {
				case "ERROR", "ERRORS", "ERRORCODE", "ERROR_CODE", "CLASSCODE", "CLASS_CODE", "SUCCESS", "HTTP_STATUS", "HTTPSTATUS", "STATUS_CODE", "STATUSCODE":
					b, err := json.Marshal(child)
					if err != nil {
						return true
					}
					var flags receiptFlags
					flags.field(strings.ToUpper(k), b)
					if !flags.valid() {
						return true
					}
				case "STATUS":
					// Resource state (enabled, active, etc.) is separate
					// from an HTTP receipt. Stop on explicit negative
					// status or an embedded error HTTP status only.
					switch status := child.(type) {
					case string:
						switch strings.ToLower(strings.TrimSpace(status)) {
						case "failed", "failure", "error", "refused":
							return true
						}
						n, e := strconv.Atoi(strings.TrimSpace(status))
						if e == nil && n >= 400 && n <= 599 {
							return true
						}
					case json.Number:
						n, e := status.Int64()
						if e == nil && n >= 400 && n <= 599 {
							return true
						}
					}
				}
				if invalid(child) {
					return true
				}
			}
		case []any:
			for _, child := range x {
				if invalid(child) {
					return true
				}
			}
		}
		return false
	}
	return invalid(value)
}

// localPath turns a link from the card into a path on the card. Links to
// other hosts are ignored so the token never leaves the card.
func (d *Device) localPath(link string) string {
	if link == "" {
		return ""
	}
	u, err := url.Parse(link)
	if err != nil || u.User != nil || u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "" && u.Scheme != "https") {
		return ""
	}
	if u.Host != "" && !strings.EqualFold(u.Host, d.base.Host) {
		return ""
	}
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasPrefix(p, "/rest/") || path.Clean(p) != p {
		return ""
	}
	return p
}

// GenerateCSR has the card make a new key and CSR for its web server.
// The card takes its subject from its own settings. Validate the signed
// request and explicit requested names before handing it to the CA.
func (d *Device) GenerateCSR(ctx context.Context, req certpush.CSRRequest) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if req.KeyAlgorithm != "" || req.KeyBitLength != 0 {
		return nil, devmsg.Own("eaton: the card selects its CSR key parameters")
	}
	if d.cfg.CABFCompliance {
		for _, name := range append([]string{req.CommonName}, req.AlternativeNames...) {
			if net.ParseIP(name) != nil {
				return nil, devmsg.Own("eaton: configured CACB compliance excludes requested IP SANs")
			}
		}
	}
	s, e := d.login(ctx)
	if e != nil {
		return nil, e
	}
	defer s.logout(ctx)
	l, e := s.actionLinks(ctx)
	if e != nil {
		return nil, e
	}
	var body any
	if d.cfg.CABFCompliance {
		body = map[string]bool{"cacbCompliance": true}
	}
	d.pending = nil
	d.pendingNames = nil
	d.needsValidCSR = true
	raw, e := s.call(ctx, http.MethodPost, l.generate, body)
	if e != nil {
		hint := ""
		var status *httpx.StatusError
		if !errors.Is(e, certpush.ErrOutcomeUnknown) && d.cfg.CABFCompliance && errors.As(e, &status) && status.Code == http.StatusBadRequest {
			hint = " (if this firmware doesn't know cacbCompliance, set CERTPUSH_EATON_CABF_COMPLIANCE=false)"
		}
		return nil, fmt.Errorf("%w%s", e, hint)
	}
	unknown := func(e error) error {
		// The transport may have returned a complete HTTP response as the
		// caller canceled. An unusable CSR still leaves generation unknown.
		return fmt.Errorf("eaton: generate CSR outcome unknown: %w: %w", errors.Join(e, ctx.Err()), certpush.ErrOutcomeUnknown)
	}
	csrPEM, e := extractCSR(raw)
	if e != nil {
		return nil, unknown(e)
	}
	parsed, e := validateCSR(csrPEM, req, d.cfg.CABFCompliance)
	if e != nil {
		return nil, unknown(e)
	}
	d.pending = parsed
	d.pendingNames = requestedNames(req)
	if len(d.pendingNames) == 0 {
		// No caller names means the card's own configured DNS identity;
		// an optional device IP may be excluded by the signing CA.
		if parsed.Subject.CommonName != "" {
			d.pendingNames = append(d.pendingNames, parsed.Subject.CommonName)
		}
		d.pendingNames = append(d.pendingNames, parsed.DNSNames...)
	}
	d.needsValidCSR = false
	return csrPEM, nil
}

func parsePEMCSR(raw []byte) []byte {
	trim := bytes.TrimSpace(raw)
	if !bytes.HasPrefix(trim, []byte("-----BEGIN CERTIFICATE REQUEST-----")) && !bytes.HasPrefix(trim, []byte("-----BEGIN NEW CERTIFICATE REQUEST-----")) {
		return nil
	}
	b, rest := pem.Decode(trim)
	if b == nil || (b.Type != "CERTIFICATE REQUEST" && b.Type != "NEW CERTIFICATE REQUEST") || len(b.Headers) != 0 || bytes.Count(trim, []byte("-----BEGIN ")) != 1 || len(bytes.TrimSpace(rest)) != 0 {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: b.Bytes})
}

// Preserve the established raw PEM, JSON string and JSON object CSR
// response shapes, but never take an arbitrary log/error string or choose
// between two contradictory requests.
func extractCSR(raw []byte) ([]byte, error) {
	if result := parsePEMCSR(raw); result != nil {
		return result, nil
	}
	var str string
	if utf8.Valid(raw) && json.Unmarshal(raw, &str) == nil {
		if result := parsePEMCSR([]byte(str)); result != nil {
			return result, nil
		}
	}
	var flags receiptFlags
	var candidates [][]byte
	valid := scanObject(raw, func(key string, v json.RawMessage) {
		flags.field(key, v)
		switch key {
		case "CSR", "RETVAL", "CERTIFICATEREQUEST", "CERTIFICATE_REQUEST":
			var candidate string
			if json.Unmarshal(v, &candidate) != nil {
				flags.invalid = true
				return
			}
			if result := parsePEMCSR([]byte(candidate)); result != nil {
				candidates = append(candidates, result)
			} else {
				flags.invalid = true
			}
		case "CLASSCODE", "CLASS_CODE", "ERRORCODE", "ERROR_CODE", "ERROR", "ERRORS", "SUCCESS", "STATUS", "HTTP_STATUS", "HTTPSTATUS", "STATUS_CODE", "STATUSCODE":
			// Already checked by receiptFlags.
		default:
			// Unknown response envelopes/fields are not proof of a
			// successful CSR and may hide contradictory refusal evidence.
			flags.invalid = true
		}
	})
	if valid && uniqueObject(raw) && flags.valid() && len(candidates) == 1 {
		return candidates[0], nil
	}
	return nil, devmsg.Own("eaton: the card's CSR answer holds no unambiguous PEM certificate request")
}

func nameEqual(a, b string) bool {
	ai, bi := net.ParseIP(a), net.ParseIP(b)
	if ai != nil || bi != nil {
		return ai != nil && bi != nil && ai.Equal(bi)
	}
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}
func containsName(name, cn string, dns []string, ips []net.IP) bool {
	if ip := net.ParseIP(name); ip != nil {
		for _, got := range ips {
			if ip.Equal(got) {
				return true
			}
		}
		return false
	}
	if cn != "" && nameEqual(cn, name) {
		return true
	}
	for _, got := range dns {
		if net.ParseIP(got) == nil && nameEqual(got, name) {
			return true
		}
	}
	return false
}

func requestedNames(req certpush.CSRRequest) []string {
	var out []string
	for _, name := range append([]string{req.CommonName}, req.AlternativeNames...) {
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}
func requestedIdentity(want []string, name string) bool {
	for _, n := range want {
		if nameEqual(n, name) {
			return true
		}
	}
	return false
}
func onlyDNSIPSANs(exts []pkix.Extension) bool {
	count := 0
	for _, ext := range exts {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		count++
		if count != 1 {
			return false
		}
		var seq asn1.RawValue
		rest, e := asn1.Unmarshal(ext.Value, &seq)
		if e != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound || len(seq.Bytes) == 0 {
			return false
		}
		for b := seq.Bytes; len(b) > 0; {
			var name asn1.RawValue
			next, e := asn1.Unmarshal(b, &name)
			if e != nil || name.Class != asn1.ClassContextSpecific || name.IsCompound || (name.Tag != 2 && name.Tag != 7) {
				return false
			}
			b = next
		}
	}
	return true
}

func validateCSR(raw []byte, req certpush.CSRRequest, compliance bool) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, devmsg.Own("eaton: invalid CSR PEM")
	}
	csr, e := x509.ParseCertificateRequest(b.Bytes)
	if e != nil || csr.CheckSignature() != nil {
		return nil, devmsg.Own("eaton: invalid or unsigned device CSR")
	}
	count := 0
	for _, attr := range csr.Subject.Names {
		if attr.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) {
			count++
		}
	}
	if count > 1 || !onlyDNSIPSANs(csr.Extensions) {
		return nil, devmsg.Own("eaton: ambiguous common name or unsupported CSR identity")
	}
	switch key := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 {
			return nil, devmsg.Own("eaton: CSR RSA key too small")
		}
	case *ecdsa.PublicKey:
		if key.Params().BitSize < 256 {
			return nil, devmsg.Own("eaton: CSR EC key too small")
		}
	default:
		return nil, devmsg.Own("eaton: unsupported CSR key type")
	}
	if compliance && (len(csr.IPAddresses) != 0 || net.ParseIP(csr.Subject.CommonName) != nil) {
		return nil, devmsg.Own("eaton: returned CSR violates requested CACB compliance")
	}
	for _, name := range csr.DNSNames {
		if net.ParseIP(name) != nil {
			return nil, devmsg.Own("eaton: CSR encodes an IP address as a DNS identity")
		}
	}
	// The card builds names from its configured network identity. An
	// omitted caller name list explicitly asks for those defaults. When
	// names are supplied, never order unrequested DNS identities; the
	// documented non-compliance mode is the only exception for card IPs.
	want := requestedNames(req)
	for _, name := range want {
		if !containsName(name, csr.Subject.CommonName, csr.DNSNames, csr.IPAddresses) {
			return nil, devmsg.Own("eaton: CSR does not contain every requested name; set the card's host name and domain name in its network settings")
		}
	}
	if len(want) > 0 {
		if csr.Subject.CommonName != "" && !requestedIdentity(want, csr.Subject.CommonName) && !(net.ParseIP(csr.Subject.CommonName) != nil && !compliance) {
			return nil, devmsg.Own("eaton: card CSR has an unrequested common name; set its host name and domain name")
		}
		for _, name := range csr.DNSNames {
			if net.ParseIP(name) != nil || !requestedIdentity(want, name) {
				return nil, devmsg.Own("eaton: card CSR has an unrequested DNS identity")
			}
		}
	}
	if csr.Subject.CommonName == "" && len(csr.DNSNames) == 0 && len(csr.IPAddresses) == 0 {
		return nil, devmsg.Own("eaton: CSR contains no TLS names")
	}
	return csr, nil
}

func certificateChain(raw []byte) ([]*x509.Certificate, error) {
	if len(raw) == 0 || len(raw) > replyLimit {
		return nil, devmsg.Own("eaton: expected a bounded PEM certificate chain")
	}
	var chain []*x509.Certificate
	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) || len(chain) == 10 {
			return nil, devmsg.Own("eaton: invalid certificate chain")
		}
		b, next := pem.Decode(rest)
		if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return nil, devmsg.Own("eaton: invalid certificate PEM")
		}
		crt, e := x509.ParseCertificate(b.Bytes)
		if e != nil {
			return nil, devmsg.Own("eaton: invalid certificate DER")
		}
		if len(chain) == 0 && crt.IsCA {
			return nil, devmsg.Own("eaton: expected a leaf certificate")
		}
		for _, prior := range chain {
			if bytes.Equal(prior.Raw, crt.Raw) {
				return nil, devmsg.Own("eaton: repeated certificate in chain")
			}
		}
		if len(chain) > 0 && (!bytes.Equal(chain[len(chain)-1].RawIssuer, crt.RawSubject) || chain[len(chain)-1].CheckSignatureFrom(crt) != nil) {
			return nil, devmsg.Own("eaton: certificate chain must be ordered leaf first")
		}
		chain = append(chain, crt)
		rest = bytes.TrimSpace(next)
	}
	if len(chain) == 0 {
		return nil, devmsg.Own("eaton: no PEM certificate to import")
	}
	return chain, nil
}

// ImportSigned sends one preselected payload, never an opportunistic leaf
// retry after a generic failure. The card retains its own private key.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	if d.needsValidCSR {
		return devmsg.Own("eaton: generate a valid CSR before retrying import")
	}
	if len(cert.KeyPEM) != 0 {
		return devmsg.Own("eaton: private keys must not be uploaded to the card")
	}
	if len(bytes.TrimSpace(cert.CertPEM)) == 0 {
		return devmsg.Own("eaton: no PEM certificate to import")
	}
	full := cert.FullChain()
	chain, e := certificateChain(full)
	if e != nil {
		return e
	}
	if d.pending != nil {
		leaf := chain[0]
		if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, d.pending.RawSubjectPublicKeyInfo) {
			return devmsg.Own("eaton: signed leaf does not match the latest CSR key")
		}
		for _, name := range d.pendingNames {
			if !containsName(name, "", leaf.DNSNames, leaf.IPAddresses) {
				return devmsg.Own("eaton: signed leaf lost a requested CSR identity")
			}
		}
		// Card-added IPs in a non-compliance CSR may be omitted by the CA
		// if not requested; the CA must not add a new identity beyond CSR.
		if !onlyDNSIPSANs(leaf.Extensions) {
			return devmsg.Own("eaton: signed leaf has unsupported identities")
		}
		if leaf.Subject.CommonName != "" && !containsName(leaf.Subject.CommonName, d.pending.Subject.CommonName, d.pending.DNSNames, d.pending.IPAddresses) {
			return devmsg.Own("eaton: signed leaf contains unexpected common name")
		}
		for _, name := range leaf.DNSNames {
			if net.ParseIP(name) != nil || !containsName(name, d.pending.Subject.CommonName, d.pending.DNSNames, d.pending.IPAddresses) {
				return devmsg.Own("eaton: signed leaf contains unexpected DNS identity")
			}
		}
		for _, ip := range leaf.IPAddresses {
			if !containsName(ip.String(), d.pending.Subject.CommonName, d.pending.DNSNames, d.pending.IPAddresses) {
				return devmsg.Own("eaton: signed leaf contains unexpected IP identity")
			}
		}
	}
	payload := full
	if d.cfg.LeafOnly {
		payload = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[0].Raw})
	}
	s, e := d.login(ctx)
	if e != nil {
		return e
	}
	defer s.logout(ctx)
	l, e := s.actionLinks(ctx)
	if e != nil {
		return e
	}
	raw, e := s.call(ctx, http.MethodPost, l.imp, map[string]string{"certificate": string(payload), "format": "PEM"})
	if e == nil {
		if valid, _ := importReceipt(raw); !valid {
			e = devmsg.OutcomeUnknown("eaton: import response did not confirm certificate installation", ctx.Err())
		}
	}
	if e != nil {
		if errors.Is(e, certpush.ErrOutcomeUnknown) {
			d.pending = nil
			d.pendingNames = nil
			d.needsValidCSR = true
		}
		return devmsg.Upload("eaton: import certificate (it must be signed from the card's latest CSR)", e)
	}
	d.pending = nil
	d.pendingNames = nil
	d.needsValidCSR = true
	return nil
}
