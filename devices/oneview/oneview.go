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
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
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
	needsValidCSR                               bool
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
	cause  error
}

func (e *apiError) Error() string {
	if e.status == 0 {
		return fmt.Sprintf("oneview: HTTPS %s request failed; check connectivity and trust", e.method)
	}
	return fmt.Sprintf("oneview: %s request failed (HTTP %d)", e.method, e.status)
}
func (e *apiError) Unwrap() error     { return e.cause }
func (e *apiError) SafeError() string { return e.Error() }

type safeTimeout struct{}

func (safeTimeout) Error() string   { return "timed out" }
func (safeTimeout) Timeout() bool   { return true }
func (safeTimeout) Temporary() bool { return false }

// Keep only safe typed facts, including in the unwrapped cause tree. A
// transport or response-read error can contain a session token, URL or
// arbitrary device text even if its outer diagnostic has been scrubbed.
func safeAPICause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var status *httpx.StatusError
	if errors.As(err, &status) && status != nil {
		facts = append(facts, &httpx.StatusError{Code: status.Code})
	}
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) && trust != nil {
		facts = append(facts, &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")})
	}
	var op *net.OpError
	if errors.As(err, &op) && op != nil && op.Op == "dial" {
		facts = append(facts, &net.OpError{Op: "dial", Err: devmsg.Own("could not open the connection")})
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, safeTimeout{})
	}
	if len(facts) == 0 {
		return devmsg.Own("the HTTPS request or response did not complete")
	}
	return errors.Join(facts...)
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

// CSR generation can change the appliance's pending key even if its response
// is lost or unusable. Never treat that result as a valid request.
func unknownCSR(err error) error {
	return fmt.Errorf("oneview: CSR generation outcome unknown; check the appliance pending CSR: %w: %w", err, certpush.ErrOutcomeUnknown)
}

// validObject rejects ambiguous JSON receipts, including duplicate keys
// which encoding/json would otherwise silently overwrite (case-insensitively).
// Bound the nesting depth; accept other well-formed resource fields.
func validObject(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	fold := func(r rune) rune {
		smallest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < smallest {
				smallest = next
			}
		}
		return smallest
	}
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 64 {
			return false
		}
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				key, err := dec.Token()
				k, ok := key.(string)
				if err != nil || !ok {
					return false
				}
				k = strings.Map(fold, k)
				if seen[k] || !value(depth+1) {
					return false
				}
				seen[k] = true
			}
			end, err := dec.Token()
			return err == nil && end == json.Delim('}')
		case json.Delim('['):
			for dec.More() {
				if !value(depth + 1) {
					return false
				}
			}
			end, err := dec.Token()
			return err == nil && end == json.Delim(']')
		default:
			_, delim := tok.(json.Delim)
			return !delim
		}
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || trimmed[0] != '{' || !value(0) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

// positiveMutationReceipt recognizes a positive CSR/task receipt even if
// a later duplicate or malformed field would defeat normal JSON decoding.
// A conflicting HTTP refusal and receipt is uncertain, never retryable.
// The caller supplies at most the bounded reply size.
func positiveMutationReceipt(b []byte, csr bool) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return false
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false
		}
		name, ok := key.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return false
		}
		var field string
		if csr && strings.EqualFold(name, "base64Data") && json.Unmarshal(value, &field) == nil &&
			strings.Contains(field, "-----BEGIN CERTIFICATE REQUEST-----") {
			return true
		}
		if !csr && strings.EqualFold(name, "uri") && json.Unmarshal(value, &field) == nil && taskURI.MatchString(field) {
			return true
		}
	}
	return false
}

// OneView's API error resource includes a top-level errorCode (see the
// API reference's Response Codes section). Do not allow a nonempty error
// code to coexist with a positive session, CSR or task receipt. Task
// terminal failures remain definitive; their diagnostics are not printed.
func contradictoryErrorCode(b []byte, output any) bool {
	if t, ok := output.(*task); ok {
		switch t.State {
		case "Error", "Interrupted", "Cancelled", "Killed", "Terminated":
			return false
		}
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil {
		return true
	}
	for key, raw := range fields {
		if strings.EqualFold(key, "errorCode") {
			val := bytes.TrimSpace(raw)
			if bytes.Equal(val, []byte("null")) {
				continue
			}
			var code string
			if json.Unmarshal(val, &code) != nil || strings.TrimSpace(code) != "" {
				return true
			}
		}
	}
	return false
}

type taskFailure string

func (e taskFailure) Error() string {
	return fmt.Sprintf("oneview: import task did not complete cleanly (%s)", string(e))
}

func (d *Device) call(ctx context.Context, method, path, auth string, input, output any, want int) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	csrMutation := method == http.MethodPost && path == csrPath
	importMutation := method == http.MethodPut && path == httpsCert
	mutation := csrMutation || importMutation
	unknown := func(err error, accepted bool) error {
		if csrMutation {
			return unknownCSR(err)
		}
		if importMutation {
			if accepted {
				return unknownImport(err)
			}
			return fmt.Errorf("oneview: import outcome unknown: %w: %w", err, certpush.ErrOutcomeUnknown)
		}
		return err
	}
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
	var connected, sent atomic.Bool
	if mutation {
		// Never replay a possible certificate write via a redirect or transport.
		req.GetBody = nil
		req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil {
					sent.Store(true)
				}
			},
		}))
	}
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if e := ctx.Err(); e != nil {
		return e
	}
	res, e := client.Do(req)
	if e != nil {
		api := &apiError{method: method, cause: errors.Join(safeAPICause(e), safeAPICause(ctx.Err()))}
		transport := client.Transport
		if transport == nil {
			transport = http.DefaultTransport
		}
		_, standard := transport.(*http.Transport)
		// Only the standard transport's trace boundary proves no HTTP dispatch.
		// A custom transport need not emit these callbacks.
		if mutation && (!standard || connected.Load() || sent.Load()) {
			return unknown(api, false)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return api
	}
	defer res.Body.Close()
	const limit = 2 << 20
	if res.StatusCode != want {
		api := &apiError{method: method, status: res.StatusCode, cause: &httpx.StatusError{Code: res.StatusCode}}
		// Other 2xx, redirects, intermediary timeouts/throttling and
		// server errors cannot establish whether the write was applied.
		if mutation && (res.StatusCode < 400 || res.StatusCode >= 500 ||
			res.StatusCode == http.StatusRequestTimeout || res.StatusCode == http.StatusTooManyRequests) {
			return unknown(api, false)
		}
		if mutation {
			// Refusal status normally governs. A conflicting positive receipt
			// may mean the key or certificate changed despite the HTTP status.
			b, readErr := io.ReadAll(io.LimitReader(res.Body, limit+1))
			trimmed := bytes.TrimSpace(b)
			media := strings.ToLower(strings.TrimSpace(strings.SplitN(res.Header.Get("Content-Type"), ";", 2)[0]))
			declaredJSON := media == "application/json" || strings.HasSuffix(media, "+json")
			malformedJSON := (declaredJSON || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['))) && (!utf8.Valid(trimmed) || !json.Valid(trimmed))
			if positiveMutationReceipt(b, csrMutation) || readErr != nil || len(b) > limit ||
				(res.ContentLength > 0 && int64(len(b)) != res.ContentLength) || malformedJSON {
				api.cause = errors.Join(api.cause, safeAPICause(readErr), safeAPICause(ctx.Err()))
				return unknown(api, false)
			}
		}
		return api
	}
	if output == nil {
		return nil
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil {
		if ctx.Err() != nil {
			return unknown(ctx.Err(), true)
		}
		return unknown(&apiError{method: method, cause: safeAPICause(e)}, true)
	}
	if len(b) > limit || (res.ContentLength > 0 && int64(len(b)) != res.ContentLength) || !validObject(b) || json.Unmarshal(b, output) != nil || contradictoryErrorCode(b, output) {
		return unknown(errors.New("oneview: invalid API response"), true)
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
		if errors.Is(err, errVerifiedRestart) {
			err = nil
		}
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		// Logout is bounded best-effort cleanup. It must not change the
		// confirmed operation result or the classification of an earlier failure.
		_ = d.call(clean, http.MethodDelete, login, sess.ID, nil, nil, http.StatusNoContent)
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

// containsTLSNames requires every requested identity to appear in the
// corresponding DNS or IP SAN type. It does not reject appliance-added
// names: the shared CSR workflow permits a device to add its own names.
func containsTLSNames(want, dns []string, ips []net.IP) bool {
	for _, name := range want {
		ip := net.ParseIP(name)
		if ip == nil {
			if !includesCSRName(dns, name) {
				return false
			}
		} else {
			found := false
			for _, actual := range ips {
				if ip.Equal(actual) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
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
		d.needsValidCSR = true
		if e := d.call(ctx, http.MethodPost, csrPath, token, p, &out, http.StatusOK); e != nil {
			return e
		}
		raw := bytes.TrimSpace([]byte(out.PEM))
		b, rest := pem.Decode(raw)
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE REQUEST-----")) ||
			bytes.Count(raw, []byte("-----BEGIN ")) != 1 ||
			b == nil || b.Type != "CERTIFICATE REQUEST" || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return unknownCSR(errors.New("oneview: appliance returned invalid CSR PEM"))
		}
		var e error
		parsed, e = x509.ParseCertificateRequest(b.Bytes)
		if e != nil || parsed.CheckSignature() != nil {
			return unknownCSR(errors.New("oneview: appliance returned an invalid or unsigned CSR"))
		}
		switch k := parsed.PublicKey.(type) {
		case *rsa.PublicKey:
			if k.N.BitLen() < 2048 {
				return unknownCSR(errors.New("oneview: CSR contains an undersized RSA key"))
			}
		case *ecdsa.PublicKey:
			if k.Params().BitSize < 256 {
				return unknownCSR(errors.New("oneview: CSR contains an undersized ECDSA key"))
			}
		default:
			return unknownCSR(errors.New("oneview: appliance returned unsupported CSR key type"))
		}
		// Match explicit requested names, not wildcard coverage. A wildcard
		// cannot stand in for a requested host or an IP address.
		commonNames := 0
		for _, name := range parsed.Subject.Names {
			if name.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) {
				commonNames++
			}
		}
		if commonNames != 1 || !includesCSRName([]string{parsed.Subject.CommonName}, in.CommonName) ||
			!containsTLSNames(names, parsed.DNSNames, parsed.IPAddresses) {
			return unknownCSR(errors.New("oneview: appliance CSR does not contain all requested TLS names"))
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	d.pending = parsed
	d.needsValidCSR = false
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
		// pem.Decode can skip a malformed leading block; the original
		// bundle is uploaded, so reject any skipped material or PEM headers.
		if p == nil || p.Type != "CERTIFICATE" || len(p.Headers) != 0 ||
			bytes.Count(b[:len(b)-len(rest)], []byte("-----BEGIN ")) != 1 {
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
	if d.needsValidCSR {
		return errors.New("oneview: generate a valid CSR before retrying import")
	}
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
		names := append([]string(nil), d.pending.DNSNames...)
		for _, ip := range d.pending.IPAddresses {
			names = append(names, ip.String())
		}
		if !containsTLSNames(names, chain[0].DNSNames, chain[0].IPAddresses) {
			return errors.New("oneview: signed certificate lost an appliance CSR name")
		}
	}
	// Standalone certpush import uses a fresh Device; the appliance validates
	// the signed leaf against its own key and the CA chain in that case.
	e = d.withSession(ctx, func(token string) error {
		var t task
		if e := d.call(ctx, http.MethodPut, httpsCert, token, pemData{string(full)}, &t, http.StatusAccepted); e != nil {
			var api *apiError
			if !errors.Is(e, certpush.ErrOutcomeUnknown) && errors.As(e, &api) && api.status == http.StatusBadRequest {
				// The status alone has other causes too, so this is only a hint.
				// https://community.hpe.com/t5/hpe-oneview/rest-api-upload-ca-chain/m-p/7260085
				return fmt.Errorf("%w: OneView refused the certificate. One possible cause is a CA that OneView doesn't have: see whether the CA's root and intermediate certificates are under Settings, Security, Manage certificates", e)
			}
			return e
		}
		if !taskURI.MatchString(t.URI) {
			return unknownImport(errors.New("oneview: invalid task URI"))
		}
		// An immediately terminal task is already an outcome. A contradictory
		// success on a later poll cannot overwrite an explicit terminal failure.
		// A URI-only acceptance is still valid; poll to determine the result.
		switch t.State {
		case "Error", "Interrupted", "Cancelled", "Killed", "Terminated":
			return taskFailure(t.State)
		case "Warning":
			return unknownImport(errors.New("oneview: import task ended in Warning; the certificate may still have been installed"))
		case "", "Completed", "New", "Pending", "Running", "Starting":
		default:
			return unknownImport(errors.New("oneview: unexpected import task state"))
		}
		pollErr := d.waitTask(ctx, token, t.URI)
		if pollErr == nil {
			// The import is done, and the restart that follows can already
			// be under way when the session is closed.
			return errVerifiedRestart
		}
		var terminal taskFailure
		if errors.As(pollErr, &terminal) {
			if t.State == "Completed" {
				return unknownImport(errors.New("oneview: contradictory terminal import task states"))
			}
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
	} else if errors.Is(e, certpush.ErrOutcomeUnknown) {
		d.pending = nil
		d.needsValidCSR = true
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
