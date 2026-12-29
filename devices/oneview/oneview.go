// Package oneview renews the HPE OneView appliance HTTPS certificate via
// REST API 8200. OneView retains custody of the CSR private key. The API
// address must be covered by the old and replacement certificates, and
// its configured trust bundle must trust both during task polling.
package oneview

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
)

const (
	apiVersion = "8200"
	login      = "/rest/login-sessions"
	httpsCert  = "/rest/certificates/https"
	csrPath    = httpsCert + "/certificaterequest"
)

// Config holds the advisory API version's HTTPS endpoint and session login.
type Config struct {
	BaseURL, Username, Password, Domain, CAFile string
	CNSA                                        bool
}

// EnvVars describes OneView configuration.
var EnvVars = []string{"CERTPUSH_ONEVIEW_URL", "CERTPUSH_ONEVIEW_USERNAME", "CERTPUSH_ONEVIEW_PASSWORD",
	"CERTPUSH_ONEVIEW_DOMAIN (optional)", "CERTPUSH_ONEVIEW_CA_FILE (optional)", "CERTPUSH_ONEVIEW_CNSA (optional)"}

// ConfigFromEnv reads CERTPUSH_ONEVIEW_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("oneview", "ONEVIEW")
	c := Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true),
		Domain: r.Str("DOMAIN", false), CAFile: r.Str("CA_FILE", false), CNSA: r.Bool("CNSA", false)}
	return c, r.Err()
}

type Device struct {
	cfg                                         Config
	origin, address, hostname                   string
	client                                      *http.Client
	pollEvery, taskTimeout, verificationTimeout time.Duration
	mu                                          sync.Mutex
	pending                                     *x509.CertificateRequest
}

var _ certpush.CSRDevice = (*Device)(nil)

// New returns a device using server-authenticated HTTPS without redirects.
func New(c Config) (*Device, error) {
	u, e := url.Parse(c.BaseURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawPath != "" ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("oneview: expected a trusted HTTPS origin")
	}
	if c.Username == "" || c.Password == "" {
		return nil, errors.New("oneview: username and password required")
	}
	p := u.Port()
	if p == "" {
		p = "443"
	}
	n, e := strconv.Atoi(p)
	if e != nil || n < 1 || n > 65535 {
		return nil, errors.New("oneview: invalid HTTPS port")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, errors.New("oneview: cannot read configured CA file")
		}
		pool, e := x509.SystemCertPool()
		if e != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("oneview: configured CA file contains no PEM certificates")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	u.Path = ""
	return &Device{cfg: c, origin: u.String(), hostname: u.Hostname(), address: net.JoinHostPort(u.Hostname(), p),
		client:    &http.Client{Transport: tr, Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		pollEvery: 2 * time.Second, taskTimeout: 3 * time.Minute, verificationTimeout: 45 * time.Second}, nil
}

// Name implements certpush.Device.
func (*Device) Name() string { return "oneview" }

// Address implements certpush.Device.
func (d *Device) Address() string { return d.address }

type loginInput struct {
	Username string `json:"userName"`
	Password string `json:"password"`
	Domain   string `json:"authLoginDomain,omitempty"`
}
type pemData struct {
	PEM string `json:"base64Data"`
}

// apiError retains only the response status or transport classification.
type apiError struct {
	method string
	status int // zero when HTTPS transport failed
}

func (e *apiError) Error() string {
	if e.status == 0 {
		return fmt.Sprintf("oneview: HTTPS %s request failed; check connectivity and trust", e.method)
	}
	return fmt.Sprintf("oneview: %s request failed (HTTP %d)", e.method, e.status)
}
func gatewayStatus(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

func restartLikely(err error) bool {
	var e *apiError
	return errors.As(err, &e) && (e.status == 0 || e.status == http.StatusUnauthorized || e.status == http.StatusForbidden || gatewayStatus(e.status))
}

// errVerifiedRestart marks an import that worked, after which the web services
// restart: closing the session may fail then.
var errVerifiedRestart = errors.New("oneview: certificate imported, web services restarting")

func unknownImport(err error) error {
	return fmt.Errorf("oneview: accepted import outcome unknown: %w: %w", err, certpush.ErrOutcomeUnknown)
}

type taskFailure string

func (e taskFailure) Error() string {
	return fmt.Sprintf("oneview: import task did not complete cleanly (%s)", string(e))
}

func (d *Device) call(ctx context.Context, method, path, auth string, input, output any, want int) error {
	var r io.Reader
	if input != nil {
		p, e := json.Marshal(input)
		if e != nil {
			return errors.New("oneview: cannot encode request")
		}
		r = bytes.NewReader(p)
	}
	req, e := http.NewRequestWithContext(ctx, method, d.origin+path, r)
	if e != nil {
		return errors.New("oneview: cannot build request")
	}
	req.Header.Set("X-API-Version", apiVersion)
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Auth", auth)
	}
	res, e := d.client.Do(req)
	if e != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &apiError{method: method}
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		return &apiError{method: method, status: res.StatusCode}
	}
	if output == nil {
		return nil
	}
	replyError := func(err error) error {
		if method == http.MethodPut && path == httpsCert && want == http.StatusAccepted {
			return unknownImport(err)
		}
		return err
	}
	const limit = 2 << 20
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil {
		if ctx.Err() != nil {
			return replyError(ctx.Err())
		}
		return replyError(&apiError{method: method})
	}
	if len(b) > limit || json.Unmarshal(b, output) != nil {
		return replyError(errors.New("oneview: invalid API response"))
	}
	return nil
}

// HPE OneView API 8200, Login Sessions: https://support.hpe.com/docs/display/public/dp00007131en_us/index.html#rest/login-sessions
func (d *Device) withSession(ctx context.Context, fn func(string) error) (err error) {
	var sess struct {
		ID string `json:"sessionID"`
	}
	if e := d.call(ctx, http.MethodPost, login, "", loginInput{d.cfg.Username, d.cfg.Password, d.cfg.Domain}, &sess, http.StatusOK); e != nil {
		return fmt.Errorf("oneview: login: %w", e)
	}
	if sess.ID == "" || strings.ContainsAny(sess.ID, " \t\r\n") {
		return errors.New("oneview: invalid session ID")
	}
	defer func() {
		restarted := errors.Is(err, errVerifiedRestart)
		if restarted {
			err = nil
		}
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if e := d.call(clean, http.MethodDelete, login, sess.ID, nil, nil, http.StatusNoContent); e != nil {
			// Restarted web services may already have discarded the session
			// or may still be unavailable even after the TLS leaf is served.
			if !restarted || !restartLikely(e) {
				err = errors.Join(err, fmt.Errorf("oneview: logout: %w", e))
			}
		}
	}()
	return fn(sess.ID)
}

type csrInput struct {
	CN       string `json:"commonName"`
	SAN      string `json:"alternativeName,omitempty"`
	Category string `json:"category"`
	Country  string `json:"country,omitempty"`
	State    string `json:"state,omitempty"`
	City     string `json:"locality,omitempty"`
	Org      string `json:"organization,omitempty"`
	Unit     string `json:"organizationalUnit,omitempty"`
	CNSA     bool   `json:"cnsaCertRequested,omitempty"`
}

// includesCSRName checks explicit identifiers, not wildcard coverage. Keep
// DNS and IP distinct so a DNS SAN cannot stand in for an IP SAN.
func includesCSRName(names []string, target string) bool {
	targetIP := net.ParseIP(target)
	for _, name := range names {
		ip := net.ParseIP(name)
		if targetIP != nil || ip != nil {
			if targetIP != nil && ip != nil && targetIP.Equal(ip) {
				return true
			}
		} else if strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(target, ".")) {
			return true
		}
	}
	return false
}

// GenerateCSR creates and validates a OneView appliance request.
func (d *Device) GenerateCSR(ctx context.Context, in certpush.CSRRequest) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if in.CommonName == "" || in.KeyAlgorithm != "" || in.KeyBitLength != 0 {
		return nil, errors.New("oneview: common name required; API 8200 does not expose arbitrary CSR key parameters")
	}
	names := append([]string(nil), in.AlternativeNames...)
	if !includesCSRName(names, in.CommonName) {
		names = append(names, in.CommonName)
	}
	// Do not allow a single requested name to inject other entries into the
	// comma-delimited appliance field.
	for _, s := range names {
		if s == "" || strings.ContainsAny(s, ", \t\r\n") {
			return nil, errors.New("oneview: invalid CSR name")
		}
	}
	// Changing the appliance's pending key just to reject the returned CSR
	// is avoidable when its management name cannot appear in the request.
	if !includesCSRName(names, d.hostname) {
		return nil, errors.New("oneview: include the host from CERTPUSH_ONEVIEW_URL in the requested TLS names, or use a requested name in the URL")
	}
	var out pemData
	var parsed *x509.CertificateRequest
	e := d.withSession(ctx, func(token string) error {
		// https://support.hpe.com/docs/display/public/dp00007131en_us/index.html#appliance-certificates
		// API calls the PEM string base64Data; it is not another layer of base64.
		p := csrInput{in.CommonName, strings.Join(names, ","), "appliance", in.Country, in.State, in.City, in.Organization, in.OrgUnit, d.cfg.CNSA}
		d.pending = nil
		if e := d.call(ctx, http.MethodPost, csrPath, token, p, &out, http.StatusOK); e != nil {
			return e
		}
		b, rest := pem.Decode([]byte(out.PEM))
		if b == nil || b.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
			return errors.New("oneview: appliance returned invalid CSR PEM")
		}
		var e error
		parsed, e = x509.ParseCertificateRequest(b.Bytes)
		if e != nil || parsed.CheckSignature() != nil {
			return errors.New("oneview: appliance returned an invalid or unsigned CSR")
		}
		switch k := parsed.PublicKey.(type) {
		case *rsa.PublicKey:
			if k.N.BitLen() < 2048 {
				return errors.New("oneview: CSR contains an undersized RSA key")
			}
		case *ecdsa.PublicKey:
			if k.Params().BitSize < 256 {
				return errors.New("oneview: CSR contains an undersized ECDSA key")
			}
		default:
			return errors.New("oneview: appliance returned unsupported CSR key type")
		}
		// VerifyHostname intentionally ignores legacy CN-only certificates.
		ident := x509.Certificate{DNSNames: parsed.DNSNames, IPAddresses: parsed.IPAddresses}
		if ident.VerifyHostname(d.hostname) != nil || ident.VerifyHostname(in.CommonName) != nil {
			return errors.New("oneview: appliance CSR does not contain all requested TLS names")
		}
		for _, s := range names {
			if ident.VerifyHostname(s) != nil {
				return errors.New("oneview: appliance CSR does not contain all requested TLS names")
			}
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	d.pending = parsed
	return []byte(out.PEM), nil
}

var taskURI = regexp.MustCompile(`^/rest/tasks/[A-Za-z0-9][A-Za-z0-9-]{0,127}$`)

type task struct {
	URI   string `json:"uri"`
	State string `json:"taskState"`
}

func chainFrom(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for len(bytes.TrimSpace(b)) != 0 {
		b = bytes.TrimSpace(b)
		if !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) || len(out) == 10 {
			return nil, errors.New("oneview: expected a PEM certificate chain with at most ten certificates")
		}
		p, rest := pem.Decode(b)
		if p == nil || p.Type != "CERTIFICATE" {
			return nil, errors.New("oneview: invalid certificate PEM")
		}
		c, e := x509.ParseCertificate(p.Bytes)
		if e != nil {
			return nil, errors.New("oneview: invalid certificate in chain")
		}
		if len(out) > 0 && out[len(out)-1].CheckSignatureFrom(c) != nil {
			return nil, errors.New("oneview: certificate chain must be ordered leaf first")
		}
		out = append(out, c)
		b = rest
	}
	if len(out) == 0 {
		return nil, errors.New("oneview: empty certificate chain")
	}
	return out, nil
}

// ImportSigned installs a signed PEM chain and polls the documented async task.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(cert.KeyPEM) != 0 {
		return errors.New("oneview: import accepts only a certificate signed from the appliance CSR")
	}
	full := cert.FullChain()
	chain, e := chainFrom(full)
	if e != nil {
		return e
	}
	if chain[0].VerifyHostname(d.hostname) != nil {
		return errors.New("oneview: signed certificate does not cover the appliance HTTPS hostname")
	}
	if d.pending != nil {
		if !bytes.Equal(chain[0].RawSubjectPublicKeyInfo, d.pending.RawSubjectPublicKeyInfo) {
			return errors.New("oneview: signed certificate does not match the appliance CSR key")
		}
		for _, s := range d.pending.DNSNames {
			if chain[0].VerifyHostname(s) != nil {
				return errors.New("oneview: signed certificate lost an appliance CSR name")
			}
		}
		for _, s := range d.pending.IPAddresses {
			if chain[0].VerifyHostname(s.String()) != nil {
				return errors.New("oneview: signed certificate lost an appliance CSR name")
			}
		}
	}
	// Standalone certpush import uses a fresh Device; the appliance validates
	// the signed leaf against its own key and the CA chain in that case.
	e = d.withSession(ctx, func(token string) error {
		var t task
		if e := d.call(ctx, http.MethodPut, httpsCert, token, pemData{string(full)}, &t, http.StatusAccepted); e != nil {
			var api *apiError
			if errors.As(e, &api) && api.status == http.StatusBadRequest {
				// The status alone has other causes too, so this is only a hint.
				// https://community.hpe.com/t5/hpe-oneview/rest-api-upload-ca-chain/m-p/7260085
				return fmt.Errorf("%w: OneView refused the certificate. One possible cause is a CA that OneView doesn't have: see whether the CA's root and intermediate certificates are under Settings, Security, Manage certificates", e)
			}
			return e
		}
		if !taskURI.MatchString(t.URI) {
			return unknownImport(errors.New("oneview: invalid task URI"))
		}
		pollErr := d.waitTask(ctx, token, t.URI)
		if pollErr == nil {
			// The import is done, and the restart that follows can already
			// be under way when the session is closed.
			return errVerifiedRestart
		}
		var terminal taskFailure
		if errors.As(pollErr, &terminal) {
			return pollErr
		}
		if !restartLikely(pollErr) || ctx.Err() != nil {
			return unknownImport(errors.Join(pollErr, ctx.Err()))
		}
		// HPE documents a web-service restart after HTTPS import. The
		// accepted task may have applied even when its connection/session
		// has disappeared. Verify pins the exact DER leaf on fresh handshakes.
		// https://support.hpe.com/docs/display/public/dp00007131en_us/index.html#appliance-certificates
		check, cancel := context.WithTimeout(ctx, d.verificationTimeout)
		defer cancel()
		if err := certpush.Verify(check, d.address, d.hostname, full); err != nil {
			return unknownImport(fmt.Errorf("expected certificate not verified: %w", errors.Join(pollErr, check.Err())))
		}
		return errVerifiedRestart
	})
	if e == nil {
		d.pending = nil
	}
	return e
}

func (d *Device) waitTask(ctx context.Context, token, path string) error {
	ctx, cancel := context.WithTimeout(ctx, d.taskTimeout)
	defer cancel()
	var lastGateway error
	var gatewayFailures int
	for {
		var t task
		if e := d.call(ctx, http.MethodGet, path, token, nil, &t, http.StatusOK); e != nil {
			var api *apiError
			switch {
			case errors.As(e, &api) && gatewayStatus(api.status):
				// A short series of read-only polls lets the task report a
				// definitive outcome if the gateway recovers promptly.
				lastGateway = fmt.Errorf("oneview: cannot verify import task completion: %w", e)
				gatewayFailures++
				if gatewayFailures >= 3 {
					return lastGateway
				}
			case ctx.Err() != nil && lastGateway != nil:
				return lastGateway
			default:
				return fmt.Errorf("oneview: cannot verify import task completion: %w", e)
			}
		} else {
			lastGateway, gatewayFailures = nil, 0
			if t.URI != "" && t.URI != path {
				return errors.New("oneview: task response refers to a different resource")
			}
			switch t.State {
			case "Completed":
				return nil
			case "New", "Pending", "Running", "Starting":
			case "Warning":
				return errors.New("oneview: import task ended in Warning; the certificate may still have been installed")
			case "Error", "Interrupted", "Cancelled", "Killed", "Terminated":
				return taskFailure(t.State)
			default:
				return errors.New("oneview: unexpected import task state")
			}
		}
		timer := time.NewTimer(d.pollEvery)
		select {
		case <-ctx.Done():
			timer.Stop()
			if lastGateway != nil {
				return lastGateway
			}
			return fmt.Errorf("oneview: cannot verify import task completion: %w", ctx.Err())
		case <-timer.C:
		}
	}
}
