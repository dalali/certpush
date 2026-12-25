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
//     CSR (public CAs such as Let's Encrypt refuse IP addresses); set
//     CERTPUSH_EATON_CABF_COMPLIANCE=false to send the documented empty
//     request instead.
//  4. The CA signs the CSR.
//  5. POST .../services/webserver/serverAuthentication/certificate/actions/import
//     with {"certificate": "<PEM>", "format": "PEM"}. The full chain is sent
//     first; if the card refuses it, the leaf alone. The web server then
//     switches to the imported certificate by itself, without a reboot
//     (FoxDenHome's devicecert.py waits up to five minutes for it).
//  6. DELETE /rest/mbdetnrs/1.0/oauth2/token ends the session.
//
// Nothing is revoked or deleted: the card keeps serving its current
// certificate until the import succeeds, so a failed run leaves it as it
// was and a rerun starts again with a new CSR.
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
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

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
	// ({"cacbCompliance": true}), as public CAs require. ConfigFromEnv
	// defaults it to true; callers of New must set it, since false asks for a
	// CSR that may include the IP address.
	CABFCompliance bool
	Insecure       bool
	HTTPClient     *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_EATON_URL", "CERTPUSH_EATON_USERNAME", "CERTPUSH_EATON_PASSWORD",
	"CERTPUSH_EATON_CABF_COMPLIANCE (optional, default true)", "CERTPUSH_EATON_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_EATON_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("eaton", "EATON")
	c := Config{
		BaseURL:        r.Str("URL", true),
		Username:       r.Str("USERNAME", true),
		Password:       r.Str("PASSWORD", true),
		CABFCompliance: r.Bool("CABF_COMPLIANCE", true),
		Insecure:       r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is an Eaton Network-M2 card.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.CSRDevice = (*Device)(nil)

// New returns an Eaton card device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("eaton", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("eaton: username and password are required")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	return &Device{cfg: cfg, base: u, client: sameHostRedirects(client)}, nil
}

// sameHostRedirects returns a copy of c that refuses redirects to another
// host or scheme: the login request carries the password in its body, and
// Go resends a body on a 307 or 308 redirect.
func sameHostRedirects(c *http.Client) *http.Client {
	cc := *c
	prev := c.CheckRedirect
	cc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != via[0].URL.Scheme || !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			return fmt.Errorf("refusing redirect from %s to %s", via[0].URL.Host, req.URL.Host)
		}
		if prev != nil {
			return prev(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cc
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
	body := map[string]string{
		"username":   d.cfg.Username,
		"password":   d.cfg.Password,
		"grant_type": "password",
		"scope":      "GUIAccess",
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := httpx.JSON(ctx, d.client, http.MethodPost, d.base.String()+tokenPath, nil, body, &out); err != nil {
		var se *httpx.StatusError
		if errors.As(err, &se) && se.Code == http.StatusUnauthorized {
			return nil, fmt.Errorf("eaton: login refused (wrong user name or password?): %w", err)
		}
		return nil, fmt.Errorf("eaton: login: %w", err)
	}
	if out.AccessToken == "" {
		return nil, fmt.Errorf("eaton: login answer has no access_token")
	}
	return &session{d: d, token: out.AccessToken}, nil
}

// logout ends the session; errors don't matter, the token expires anyway.
func (s *session) logout(ctx context.Context) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.d.base.String()+tokenPath, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	_, _ = httpx.Do(s.d.client, req)
}

// call sends a request with the bearer token and returns the raw answer.
// body nil sends no body.
func (s *session) call(ctx context.Context, method, path string, body any) ([]byte, error) {
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	var req *http.Request
	var err error
	if rd != nil {
		req, err = http.NewRequestWithContext(ctx, method, s.d.base.String()+path, rd)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, s.d.base.String()+path, nil)
	}
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.token)
	return httpx.Do(s.d.client, req)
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
				Actions map[string]string `json:"actions"`
			} `json:"csr"`
			Certificate struct {
				Actions map[string]string `json:"actions"`
			} `json:"certificate"`
		} `json:"serverAuthentication"`
	}
	if json.Unmarshal(raw, &ws) != nil {
		return l, nil
	}
	if p := s.d.localPath(ws.ServerAuthentication.CSR.Actions["#generate"]); p != "" {
		l.generate = p
	}
	if p := s.d.localPath(ws.ServerAuthentication.Certificate.Actions["#import"]); p != "" {
		l.imp = p
	}
	return l, nil
}

// localPath turns a link from the card into a path on the card. Links to
// other hosts are ignored so the token never leaves the card.
func (d *Device) localPath(link string) string {
	if link == "" {
		return ""
	}
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	if u.Host != "" && !strings.EqualFold(u.Host, d.base.Host) {
		return ""
	}
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasPrefix(p, "/rest/") {
		return ""
	}
	return p
}

// GenerateCSR has the card make a new key and CSR for its web server. The
// subject comes from the card's own settings (its host name and domain), so
// the request's names are only checked against the CSR.
func (d *Device) GenerateCSR(ctx context.Context, req certpush.CSRRequest) ([]byte, error) {
	s, err := d.login(ctx)
	if err != nil {
		return nil, err
	}
	defer s.logout(context.WithoutCancel(ctx))
	l, err := s.actionLinks(ctx)
	if err != nil {
		return nil, err
	}
	var body any
	if d.cfg.CABFCompliance {
		body = map[string]bool{"cacbCompliance": true}
	}
	raw, err := s.call(ctx, http.MethodPost, l.generate, body)
	if err != nil {
		hint := ""
		var se *httpx.StatusError
		if d.cfg.CABFCompliance && errors.As(err, &se) && se.Code == http.StatusBadRequest {
			hint = " (if this firmware doesn't know cacbCompliance, set CERTPUSH_EATON_CABF_COMPLIANCE=false)"
		}
		return nil, fmt.Errorf("eaton: generate CSR: %w%s", err, hint)
	}
	csrPEM, err := extractCSR(raw)
	if err != nil {
		return nil, err
	}
	if err := checkNames(csrPEM, req); err != nil {
		return nil, err
	}
	return csrPEM, nil
}

// extractCSR finds the PEM CSR in the card's answer, which may be the PEM
// itself, a JSON string holding it, or a JSON object with it in a field.
func extractCSR(raw []byte) ([]byte, error) {
	candidates := []string{string(raw)}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		candidates = append(candidates, str)
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		for _, v := range obj {
			if s, ok := v.(string); ok {
				candidates = append(candidates, s)
			}
		}
	}
	for _, c := range candidates {
		rest := []byte(c)
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if b.Type == "CERTIFICATE REQUEST" || b.Type == "NEW CERTIFICATE REQUEST" {
				return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: b.Bytes}), nil
			}
		}
	}
	snip := strings.TrimSpace(string(raw))
	if len(snip) > 200 {
		snip = snip[:200] + "..."
	}
	return nil, fmt.Errorf("eaton: the card's CSR answer holds no PEM certificate request: %q", snip)
}

// checkNames makes sure the card's CSR covers every requested name; the
// card takes its subject from its own network settings.
func checkNames(csrPEM []byte, req certpush.CSRRequest) error {
	want := append([]string{req.CommonName}, req.AlternativeNames...)
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		// Some firmware writes a version Go may not accept; let the CA judge.
		return nil
	}
	have := map[string]bool{strings.ToLower(csr.Subject.CommonName): true}
	for _, n := range csr.DNSNames {
		have[strings.ToLower(n)] = true
	}
	var missing []string
	for _, n := range want {
		if n != "" && !have[strings.ToLower(n)] {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("eaton: the card's CSR is for %q %v, not %v: set the card's host name and domain name in its network settings so its CSR names them",
			csr.Subject.CommonName, csr.DNSNames, missing)
	}
	return nil
}

// ImportSigned imports a certificate signed from the card's last CSR. The
// full chain is tried first, then the leaf alone. The private key, if any,
// is not used: the card keeps its own.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	full := cert.FullChain()
	if !bytes.Contains(full, []byte("-----BEGIN CERTIFICATE-----")) {
		return fmt.Errorf("eaton: no PEM certificate to import")
	}
	leaf, rest := certpush.SplitLeaf(full)
	s, err := d.login(ctx)
	if err != nil {
		return err
	}
	defer s.logout(context.WithoutCancel(ctx))
	l, err := s.actionLinks(ctx)
	if err != nil {
		return err
	}
	attempts := [][]byte{full}
	if len(bytes.TrimSpace(rest)) > 0 {
		attempts = append(attempts, leaf)
	}
	var lastErr error
	for _, pemData := range attempts {
		_, err := s.call(ctx, http.MethodPost, l.imp, map[string]string{"certificate": string(pemData), "format": "PEM"})
		if err == nil {
			return nil
		}
		lastErr = err
		var se *httpx.StatusError
		if !errors.As(err, &se) || se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden {
			break
		}
	}
	return devmsg.Upload("eaton: import certificate (it must be signed from the card's latest CSR)", lastErr)
}
