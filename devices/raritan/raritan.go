// Package raritan installs a server certificate on Xerus-based PDUs.
package raritan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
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
	"github.com/dalali/certpush/internal/served"
)

type Config struct {
	BaseURL  string
	Username string
	Password string
	// CAFile replaces system trust. After moving to a publicly trusted
	// certificate, remove it or use a bundle that trusts the new chain.
	CAFile string
}

var EnvVars = []string{"CERTPUSH_RARITAN_URL", "CERTPUSH_RARITAN_USERNAME", "CERTPUSH_RARITAN_PASSWORD", "CERTPUSH_RARITAN_CA_FILE (optional; replaces system trust)"}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("raritan", "RARITAN")
	c := Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true), CAFile: r.Str("CA_FILE", false)}
	return c, r.Err()
}

type Device struct {
	base, addr, user, password string
	http                       *http.Client
	settle                     time.Duration
	mu                         sync.Mutex
}

var _ certpush.Uploader = (*Device)(nil)

func New(c Config) (*Device, error) {
	u, e := url.Parse(c.BaseURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("raritan: an HTTPS device origin without URL credentials is required")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, e := strconv.Atoi(port); e != nil || n < 1 || n > 65535 {
		return nil, errors.New("raritan: invalid HTTPS port")
	}
	if c.Username == "" || strings.Contains(c.Username, ":") || c.Password == "" {
		return nil, errors.New("raritan: username and password are required")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, errors.New("raritan: cannot read trusted CA file")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(b) {
			return nil, errors.New("raritan: invalid trusted CA file")
		}
		tr.TLSClientConfig.RootCAs = roots
	}
	h := &http.Client{Transport: tr, Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Device{base: "https://" + u.Host, addr: net.JoinHostPort(u.Hostname(), port), user: c.Username, password: c.Password, http: h, settle: 15 * time.Second}, nil
}
func (d *Device) Name() string    { return "raritan" }
func (d *Device) Address() string { return d.addr }

type safeTimeout struct{}

func (safeTimeout) Error() string   { return "timed out" }
func (safeTimeout) Timeout() bool   { return true }
func (safeTimeout) Temporary() bool { return false }

// A raw transport error may contain credentials, URL or device response
// details. Preserve only safe concrete diagnostics, even through Unwrap.
func safeCause(err error) error {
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
		facts = append(facts, &tls.CertificateVerificationError{Err: devmsg.Own("TLS verification failed")})
	}
	var op *net.OpError
	if errors.As(err, &op) && op != nil && op.Op == "dial" {
		facts = append(facts, &net.OpError{Op: "dial", Err: devmsg.Own("could not open the HTTPS connection")})
	}
	var n net.Error
	if errors.As(err, &n) && n.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, safeTimeout{})
	}
	if len(facts) == 0 {
		return devmsg.Own("HTTPS request or reply did not complete")
	}
	return errors.Join(facts...)
}

type notDispatched struct{ err error }

func (e *notDispatched) Error() string     { return e.err.Error() }
func (e *notDispatched) SafeError() string { return e.err.Error() }
func (e *notDispatched) Unwrap() error     { return e.err }

type refusal struct {
	message string
	code    int
}

func (e *refusal) Error() string      { return e.message }
func (e *refusal) SafeError() string  { return e.message }
func (e *refusal) DeviceRefused()     {}
func (e *refusal) VendorCode() string { return strconv.Itoa(e.code) }

var numericReceipt = regexp.MustCompile(`^[+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)

// The vendor's public binding describes Basic authentication and staged
// certificate flow. All mutating calls refuse redirects, including a
// supplied client, and never reconstitute the request body for a replay.
// https://help.servertech.com/json-rpc/4.3.14/md_python-json-rpc.html
func (d *Device) request(ctx context.Context, method, path, typ, step string, body io.Reader) ([]byte, error) {
	mutation := method == http.MethodPost
	endpointUnknown := func(err error) error {
		if path == uploadPath {
			return errors.Join(errUploadUnconfirmed, err)
		}
		return errors.Join(errActivationUnconfirmed, err)
	}
	failed := func(err error) error {
		return devmsg.Upload("raritan: "+step+" HTTPS request failed", errors.Join(safeCause(err), ctx.Err()))
	}
	if e := ctx.Err(); e != nil {
		return nil, &notDispatched{e}
	}
	req, e := http.NewRequestWithContext(ctx, method, d.base+path, body)
	if e != nil {
		return nil, &notDispatched{devmsg.Own("raritan: could not construct " + step + " request")}
	}
	req.SetBasicAuth(d.user, d.password)
	if typ != "" {
		req.Header.Set("Content-Type", typ)
	}
	var connected, sent atomic.Bool
	if mutation {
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
	client := *d.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if e = ctx.Err(); e != nil {
		return nil, &notDispatched{e}
	}
	resp, e := client.Do(req)
	if e != nil {
		transport := client.Transport
		if transport == nil {
			transport = http.DefaultTransport
		}
		_, standard := transport.(*http.Transport)
		if mutation && (!standard || connected.Load() || sent.Load()) {
			return nil, endpointUnknown(failed(e))
		}
		if mutation {
			return nil, &notDispatched{failed(e)}
		}
		return nil, failed(e)
	}
	defer resp.Body.Close()
	status := &httpx.StatusError{Code: resp.StatusCode}
	if resp.StatusCode != 200 && mutation && (resp.StatusCode < 400 || resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429) {
		return nil, endpointUnknown(status)
	}
	if resp.StatusCode != 200 && !mutation {
		return nil, devmsg.Wrap("raritan: "+step, status)
	}
	const max = 1 << 20
	b, readErr := io.ReadAll(io.LimitReader(resp.Body, max+1))
	incomplete := readErr != nil || len(b) > max || (resp.ContentLength > 0 && int64(len(b)) != resp.ContentLength)
	if resp.StatusCode != 200 {
		trimmed := bytes.TrimSpace(b)
		media := strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]))
		declared := media == "application/json" || strings.HasSuffix(media, "+json")
		malformed := (declared || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['))) && (!utf8.Valid(trimmed) || !json.Valid(trimmed))
		contradictory := false
		if path == uploadPath {
			// Numeric internal/unknown outcome cannot be reinterpreted as a
			// definitive refusal merely because an intermediary sent HTTP 4xx.
			switch string(trimmed) {
			case "2", "3", "4", "5": // exact documented refusal codes
			default:
				contradictory = numericReceipt.Match(trimmed)
			}
		} else if path == "/server_ssl_cert" {
			ret, code, valid, positive, evidence := activationReceipt(b)
			contradictory = positive || (evidence && (!valid || !knownActivationRefusal(ret, code)))
		}
		if incomplete || malformed || contradictory {
			return nil, endpointUnknown(errors.Join(status, safeCause(readErr), ctx.Err()))
		}
		return nil, devmsg.Wrap("raritan: "+step, status)
	}
	if incomplete {
		cause := errors.Join(status, safeCause(readErr), ctx.Err())
		if mutation {
			return nil, endpointUnknown(cause)
		}
		return nil, devmsg.Upload("raritan: could not read "+step+" response", cause)
	}
	return b, nil
}

// Scan all immediate object fields, retaining positive evidence even if
// the receipt later proves malformed or duplicates a decision field.
func scanObject(raw []byte, visit func(string, json.RawMessage)) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	first, e := dec.Token()
	if e != nil || first != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	valid := utf8.Valid(raw)
	fold := func(r rune) rune {
		smallest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < smallest {
				smallest = next
			}
		}
		return smallest
	}
	for dec.More() {
		tok, e := dec.Token()
		key, ok := tok.(string)
		if e != nil || !ok {
			return false
		}
		key = strings.Map(fold, key)
		if seen[key] {
			valid = false
		}
		seen[key] = true
		var val json.RawMessage
		if dec.Decode(&val) != nil {
			return false
		}
		visit(key, val)
	}
	end, e := dec.Token()
	if e != nil || end != json.Delim('}') {
		return false
	}
	_, e = dec.Token()
	return valid && e == io.EOF
}
func nullField(b []byte) bool { return bytes.Equal(bytes.TrimSpace(b), []byte("null")) }
func intField(b []byte) (int, bool) {
	if nullField(b) {
		return 0, false
	}
	var n int
	e := json.Unmarshal(b, &n)
	return n, e == nil
}

// Optional explicit status indicators cannot contradict the RPC result.
// An unknown value or malformed type is not a success acknowledgement.
func receiptStatus(v json.RawMessage, httpOnly bool) (ok, positive bool) {
	if nullField(v) {
		return true, false
	}
	if n, ok := intField(v); ok {
		return n == 200, n == 200
	}
	var text string
	if json.Unmarshal(v, &text) != nil {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(text)) {
	case "200":
		return true, true
	case "ok", "success", "successful", "completed":
		return !httpOnly, !httpOnly
	default:
		return false, false
	}
}

func knownActivationRefusal(ret, code *int) bool {
	if ret != nil && code != nil {
		return false
	}
	if code != nil {
		switch *code {
		case -32700, -32600, -32601, -32602:
			return true
		}
	}
	if ret != nil {
		switch *ret {
		case 1, 101, 200, 201, 202, 203, 204:
			return true
		}
	}
	return false
}
func errorEvidence(v json.RawMessage) bool {
	if nullField(v) || bytes.Equal(bytes.TrimSpace(v), []byte(`""`)) {
		return false
	}
	var obj map[string]json.RawMessage
	var list []json.RawMessage
	trim := bytes.TrimSpace(v)
	if len(trim) > 0 && trim[0] == '{' && json.Unmarshal(trim, &obj) == nil && len(obj) == 0 {
		return false
	}
	if len(trim) > 0 && trim[0] == '[' && json.Unmarshal(trim, &list) == nil && len(list) == 0 {
		return false
	}
	return true
}

// Valid responses have the expected id, and exactly one result or error
// (a JSON-RPC null counterpart is harmless). A contradictory positive
// result and error, duplicated field, wrong type or unknown version cannot
// acknowledge activation.
func activationReceipt(b []byte) (ret, code *int, valid, positive, evidence bool) {
	idOK := false
	fieldsOK := true
	resultPresent, errorPresent := false, false
	positiveAux := false
	auxiliary := func(k string, v json.RawMessage) {
		switch k {
		case "SUCCESS":
			if bytes.Equal(bytes.TrimSpace(v), []byte("true")) {
				positiveAux = true
				positive = true
			} else {
				fieldsOK = false
			}
		case "STATUS", "HTTP_STATUS", "HTTPSTATUS", "STATUS_CODE", "STATUSCODE":
			ok, p := receiptStatus(v, k != "STATUS")
			if !ok {
				fieldsOK = false
			}
			positiveAux = positiveAux || p
			positive = positive || p
		case "ERRORCODE", "ERROR_CODE":
			if !nullField(v) {
				fieldsOK = false
			}
		case "ERRORS":
			if errorEvidence(v) {
				fieldsOK = false
			}
		}
	}
	valid = scanObject(b, func(key string, val json.RawMessage) {
		switch key {
		case "ID":
			evidence = true
			n, ok := intField(val)
			idOK = ok && n == 1
		case "JSONRPC":
			evidence = true
			var version string
			if json.Unmarshal(val, &version) != nil || version != "2.0" {
				fieldsOK = false
			}
		case "RESULT":
			evidence = true
			if nullField(val) {
				return
			}
			resultPresent = true
			if !scanObject(val, func(k string, v json.RawMessage) {
				switch k {
				case "_RET_":
					n, ok := intField(v)
					if !ok {
						fieldsOK = false
						return
					}
					if n == 0 {
						positive = true
					}
					ret = &n
				case "ERROR":
					if !nullField(v) {
						fieldsOK = false
					}
				default:
					auxiliary(k, v)
				}
			}) {
				fieldsOK = false
			}
		case "ERROR":
			evidence = true
			if nullField(val) {
				return
			}
			errorPresent = true
			if !scanObject(val, func(k string, v json.RawMessage) {
				switch k {
				case "CODE":
					evidence = true
					n, ok := intField(v)
					if !ok {
						fieldsOK = false
						return
					}
					code = &n
				case "_RET_":
					if n, ok := intField(v); ok && n == 0 {
						positive = true
					}
					fieldsOK = false
				default:
					auxiliary(k, v)
				}
			}) {
				fieldsOK = false
			}
		default:
			auxiliary(key, val)
		}
	})
	if positiveAux && (errorPresent || (ret != nil && *ret != 0)) {
		fieldsOK = false
	}
	valid = valid && fieldsOK && idOK && resultPresent != errorPresent && ((resultPresent && ret != nil) || (errorPresent && code != nil))
	return
}

// The CGI endpoint names, query tag and multipart parameter names are
// interoperability identifiers. The vendor's public binding guide documents
// the upload, pending-certificate verification, activation, and numeric
// outcomes. It does not document the HTTP response envelope, so the
// checker accepts only a clear numeric status or leaves the outcome open.
// https://help.servertech.com/json-rpc/4.3.14/md_python-json-rpc.html#certificate-upload-and-installation
const uploadPath = "/cgi-bin/server_ssl_cert_upload.cgi"
const pendingPath = "/cgi-bin/server_ssl_cert_download.cgi?tag=new_cert"

func (d *Device) stage(ctx context.Context, chain, key []byte) error {
	var data bytes.Buffer
	mp := multipart.NewWriter(&data)
	for _, file := range []struct {
		field, name string
		data        []byte
	}{
		{"cert_file", "certificate.crt", chain}, {"key_file", "private.key", key},
	} {
		w, e := mp.CreateFormFile(file.field, file.name)
		if e != nil {
			return devmsg.Own("raritan: could not encode upload")
		}
		if _, e = w.Write(file.data); e != nil {
			return devmsg.Own("raritan: could not encode upload")
		}
	}
	if e := mp.Close(); e != nil {
		return devmsg.Own("raritan: could not finish upload payload")
	}
	b, e := d.request(ctx, http.MethodPost, uploadPath, mp.FormDataContentType(), "certificate upload", &data)
	if e != nil {
		return e
	}
	switch strings.TrimSpace(string(b)) {
	case "0":
		return nil
	case "1":
		return errUploadUnconfirmed
	case "2":
		return &refusal{"raritan: a pending certificate or CSR already exists; left untouched", 2}
	case "3":
		return &refusal{"raritan: device rejected the private key", 3}
	case "4":
		return &refusal{"raritan: device rejected the certificate", 4}
	case "5":
		return &refusal{"raritan: device rejected the certificate and key as a pair", 5}
	default:
		return errUploadUnconfirmed
	}
}

// installPendingKeyPair and its return value are documented in the IDL:
// https://help.servertech.com/json-rpc/4.3.13/interfacecert_1_1ServerSSLCert.html
func (d *Device) activate(ctx context.Context) error {
	req := strings.NewReader(`{"id":1,"method":"installPendingKeyPair","params":{}}`)
	b, e := d.request(ctx, http.MethodPost, "/server_ssl_cert", "application/json; charset=UTF-8", "certificate activation", req)
	if e != nil {
		return e
	}
	ret, code, valid, _, _ := activationReceipt(b)
	if !valid {
		if ret == nil && code == nil && json.Valid(b) {
			return fmt.Errorf("%w: missing activation result", errActivationUnconfirmed)
		}
		return fmt.Errorf("%w: invalid activation response", errActivationUnconfirmed)
	}
	if code != nil {
		// JSON-RPC parse, method or parameter rejection precedes execution.
		// Internal, generic or undocumented RPC failures do not establish it.
		switch *code {
		case -32700, -32600, -32601, -32602:
			return &refusal{fmt.Sprintf("raritan: activation RPC error %d", *code), *code}
		default:
			return fmt.Errorf("%w: activation RPC error is unconfirmed", errActivationUnconfirmed)
		}
	}
	switch *ret {
	case 0:
		return nil
	// Documented server certificate error codes: busy, pending, missing
	// key/certificate, invalid format or mismatched pair.
	case 1, 101, 200, 201, 202, 203, 204:
		return &refusal{fmt.Sprintf("raritan: device rejected activation (code %d)", *ret), *ret}
	default:
		return fmt.Errorf("%w: unrecognized activation result", errActivationUnconfirmed)
	}
}

var (
	errUploadUnconfirmed     = fmt.Errorf("raritan: the upload outcome is unconfirmed; check the served certificate and pending slot before retrying: %w", certpush.ErrOutcomeUnknown)
	errActivationUnconfirmed = fmt.Errorf("raritan: activation outcome unknown; check the pending slot before retrying: %w", certpush.ErrOutcomeUnknown)
)

// strictLeaf rejects skipped/malformed PEM material in the exact input
// and in the pending readback. The CGI download may return only the leaf,
// so do not assume a chain readback contract that is not documented.
func strictLeaf(raw []byte) (*x509.Certificate, error) {
	if len(raw) > 1<<20 {
		return nil, devmsg.Own("raritan: certificate chain too large")
	}
	var leaf *x509.Certificate
	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, devmsg.Own("raritan: invalid certificate PEM")
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return nil, devmsg.Own("raritan: invalid certificate PEM")
		}
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return nil, devmsg.Own("raritan: invalid certificate DER")
		}
		if leaf == nil {
			leaf = c
		}
		rest = bytes.TrimSpace(next)
	}
	if leaf == nil {
		return nil, devmsg.Own("raritan: empty certificate PEM")
	}
	return leaf, nil
}

// Validate the exact private-key upload too: tls.X509KeyPair can find
// one usable block while ignoring unrelated preceding/trailing material.
func strictPrivateKey(raw []byte) bool {
	if len(raw) > 1<<20 {
		return false
	}
	trim := bytes.TrimSpace(raw)
	if !bytes.HasPrefix(trim, []byte("-----BEGIN ")) || bytes.Count(trim, []byte("-----BEGIN ")) != 1 {
		return false
	}
	b, rest := pem.Decode(trim)
	if b == nil || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return false
	}
	switch b.Type {
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
		return true
	}
	return false
}

// Install never clears or replaces another pending certificate. The API
// has one pending slot and no atomic compare-and-activate operation; do
// not run other certificate managers on the same device concurrently.
func (d *Device) Install(ctx context.Context, c certpush.Certificate) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	chain := c.FullChain()
	pair, e := tls.X509KeyPair(c.CertPEM, c.KeyPEM)
	if e != nil || !strictPrivateKey(c.KeyPEM) {
		return errors.New("raritan: a PEM certificate and matching private key are required")
	}
	leaf, e := strictLeaf(chain)
	if e != nil || !bytes.Equal(leaf.Raw, pair.Certificate[0]) {
		return devmsg.Own("raritan: invalid certificate chain")
	}
	if e = d.stage(ctx, chain, c.KeyPEM); e != nil {
		if errors.Is(e, errUploadUnconfirmed) {
			// No activation or deletion follows a lost staging answer. Only
			// the existing exact served-leaf check can confirm the desired
			// endpoint (not cleanup or ownership of the pending slot).
			if ctx.Err() != nil {
				return errors.Join(e, ctx.Err())
			}
			return d.checkServed(ctx, c.CertPEM, e)
		}
		return devmsg.Upload("raritan: certificate upload", e)
	}
	pendingUnknown := func(e error) error {
		return fmt.Errorf("raritan: uploaded pair left pending; did not activate: %w: %w", e, certpush.ErrOutcomeUnknown)
	}
	b, e := d.request(ctx, http.MethodGet, pendingPath, "", "pending certificate readback", nil)
	if e != nil {
		return pendingUnknown(e)
	}
	actual, e := strictLeaf(b)
	if e != nil || !bytes.Equal(actual.Raw, pair.Certificate[0]) {
		return pendingUnknown(devmsg.Own("staged certificate did not match requested leaf"))
	}
	if e = d.activate(ctx); e != nil {
		failed := fmt.Errorf("%w; inspect the pending entry in the device's TLS certificate settings before activating or clearing it", e)
		if errors.Is(e, errActivationUnconfirmed) {
			if ctx.Err() != nil {
				return errors.Join(failed, ctx.Err())
			}
			return d.checkServed(ctx, c.CertPEM, failed)
		}
		var before *notDispatched
		if errors.As(e, &before) {
			return pendingUnknown(failed)
		}
		return failed
	}
	return nil
}

func (d *Device) checkServed(ctx context.Context, leaf []byte, outcome error) error {
	base := &url.URL{Scheme: "https", Host: d.addr}
	err := served.Within(ctx, d.settle, base, leaf, outcome)
	if err != nil && ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	return err
}
