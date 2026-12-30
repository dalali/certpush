package netscaler

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// Create/update of the server certificate-key pair changes which files the
// running configuration uses. Preserve the existing response interpretation
// and readback policy, but do not follow redirects or replay a write.
// https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/api-reference/configuration/sslcertkey.html
func (d *Device) changePair(ctx context.Context, path string, body any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return pairBeforeDispatch{err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+"/nitro/v1/config"+path, bytes.NewReader(data))
	if err != nil {
		return pairBeforeDispatch{err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-NITRO-USER", d.cfg.Username)
	req.Header.Set("X-NITRO-PASS", d.cfg.Password)
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// Keep httpx.Do's response semantics, but retain the request/read
	// boundary: a typed error from Body.Read cannot prove predispatch.
	resp, err := client.Do(req)
	if err != nil {
		if redirect := pairRedirectError(err); redirect != nil {
			return redirect
		}
		_, standard := client.Transport.(*http.Transport)
		if client.Transport == nil {
			_, standard = http.DefaultTransport.(*http.Transport)
		}
		if standard && pairRequestPreDispatch(err) {
			return pairBeforeDispatch{err}
		}
		return err
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxPairReply+1))
	if err != nil {
		if redirect := pairRedirectError(err); redirect != nil {
			return redirect
		}
		return err
	}
	if len(reply) > maxPairReply || (resp.ContentLength > 0 && int64(len(reply)) != resp.ContentLength) {
		// The status is known, but the incomplete receipt cannot establish
		// nonapplication, even if its prefix looks like a NITRO failure.
		return &httpx.StatusError{Code: resp.StatusCode}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// A redirect that we did not follow does not establish a NITRO
		// refusal. Route it through the existing readback policy.
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return &httpx.StatusError{Code: resp.StatusCode}
		}
		return pairReceipt{status: resp.StatusCode, code: pairNitroCode(reply)}
	}
	return nil
}

// pairReceipt can only be constructed after a complete, bounded response
// has been read. A StatusError from a custom transport or reader is not
// that evidence. Retain only the typed status and validated numeric code.
type pairReceipt struct{ status, code int }

func (e pairReceipt) Error() string { return e.Unwrap().Error() }
func (e pairReceipt) Unwrap() error { return &httpx.StatusError{Code: e.status} }

const maxPairReply = 8 << 20

// readPairOutcome is the authoritative readback for an uncertain pair
// write, not the ordinary lookup used elsewhere. Only a complete response
// to the specific resource can establish which files it uses or absence.
func (d *Device) readPairOutcome(ctx context.Context, name string) (*certKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.base.String()+"/nitro/v1/config/sslcertkey/"+url.PathEscape(name), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-NITRO-USER", d.cfg.Username)
	req.Header.Set("X-NITRO-PASS", d.cfg.Password)
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPairReply+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPairReply || (resp.ContentLength > 0 && int64(len(data)) != resp.ContentLength) {
		return nil, fmt.Errorf("%w: %w", &httpx.StatusError{Code: resp.StatusCode}, devmsg.Own("certificate-key readback was incomplete"))
	}
	// A bare 404 can originate from an intermediary, not from NITRO.
	// Only a complete receipt with an authoritative missing-object code
	// proves absence after a possibly applied pair write.
	if (resp.StatusCode == http.StatusNotFound || resp.StatusCode == 599) && isMissing(pairNitroCode(data)) {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &httpx.StatusError{Code: resp.StatusCode}
	}
	var out struct {
		ErrorCode  int               `json:"errorcode"`
		SSLCertKey []json.RawMessage `json:"sslcertkey"`
	}
	if !uniquePairFields(data, "errorcode", "sslcertkey") || json.Unmarshal(data, &out) != nil || out.ErrorCode != 0 {
		return nil, devmsg.Own("invalid certificate-key readback")
	}
	if len(out.SSLCertKey) == 0 {
		return &certKey{CertKey: name}, nil
	} // no file evidence, not absence
	if len(out.SSLCertKey) != 1 {
		return nil, devmsg.Own("ambiguous certificate-key readback")
	}
	var ck certKey
	if !uniquePairFields(out.SSLCertKey[0], "certkey", "cert", "key") || json.Unmarshal(out.SSLCertKey[0], &ck) != nil || ck.CertKey != name {
		return nil, devmsg.Own("invalid certificate-key readback")
	}
	return &ck, nil
}

// Recognized scalar/object fields must not be duplicated, including
// aliases accepted by encoding/json. Unrelated vendor fields are ignored.
func uniquePairFields(data []byte, fields ...string) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return false
		}
		for _, field := range fields {
			if strings.EqualFold(name, field) {
				if seen[field] {
					return false
				}
				seen[field] = true
			}
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return false
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return false
	}
	return json.Valid(data)
}

func pairNitroCode(data []byte) int {
	if !uniquePairFields(data, "errorcode") {
		return 0
	}
	return nitroErrorCode(string(data))
}

// A wrapped redirect status from a supplied transport or response
// reader must use the same readback policy as a redirect response.
// Discard the body and any claimed refusal code, not the safe caller stop.
func pairRedirectError(err error) error {
	var st *httpx.StatusError
	if !errors.As(err, &st) || st.Code < 300 || st.Code >= 400 {
		return nil
	}
	causes := []error{&httpx.StatusError{Code: st.Code}}
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, marker) {
			causes = append(causes, marker)
		}
	}
	return errors.Join(causes...)
}

// Retain only our own diagnostic and sanitized causes, including in the
// unwrapped tree. Keep the diagnostic when legoflow persists devmsg.Safe.
type pairOutcomeError struct {
	message string
	cause   error
}

func (e pairOutcomeError) Error() string     { return e.message }
func (e pairOutcomeError) SafeError() string { return e.message }
func (e pairOutcomeError) Unwrap() error     { return e.cause }

func pairDiagnostic(op string, reason error) error {
	return pairOutcomeError{message: op + ": " + devmsg.Safe(reason), cause: reason}
}

// An exact new-file readback does not confirm the remainder of Install
// (chain linking and saving); every path that retains the new files is
// still unconfirmed. Preserve the original failure, failed readback cause
// and any concurrent caller stop.
func pairUnconfirmed(ctx context.Context, change, readback error, note string) error {
	causes := []error{certpush.ErrOutcomeUnknown, change}
	message := change.Error() + " (the outcome is unconfirmed: " + note
	if readback != nil {
		safe := safePairCause(readback)
		causes = append(causes, safe)
		message += "; readback: " + devmsg.Safe(safe)
	}
	if marker := ctx.Err(); marker != nil && !errors.Is(errors.Join(causes...), marker) {
		causes = append(causes, marker)
		message += "; " + devmsg.Safe(marker)
	}
	return pairOutcomeError{message: message + ")", cause: errors.Join(causes...)}
}

// A definite rejection or old/absent pair readback remains definite even
// if the caller concurrently stopped. Preserve that stop, including one
// during the existing cleanup, without changing the cleanup policy.
func pairCallerStop(ctx context.Context, err error) error {
	if marker := ctx.Err(); marker != nil && !errors.Is(err, marker) {
		return pairOutcomeError{message: err.Error() + "; " + devmsg.Safe(marker), cause: errors.Join(err, marker)}
	}
	return err
}

// pairDefiniteError positively establishes nonapplication of the primary
// pair change, not just the absence of an uncertainty marker. Keep all
// safe causes (including a concurrent caller stop or gateway response).
type pairDefiniteError struct{ error }

func (e pairDefiniteError) Unwrap() error     { return e.error }
func (e pairDefiniteError) SafeError() string { return e.Error() }
func (e pairDefiniteError) DeviceRefused()    {}

// A failure independently known to occur before request dispatch is not
// a device refusal, even if a subsequent read sees an old or absent pair.
// Only classify concrete dial and TLS verification failures here; a
// generic connection or caller error might have followed a write.
type pairBeforeDispatch struct{ error }

func (e pairBeforeDispatch) Unwrap() error { return e.error }

func pairPreDispatch(err error) bool {
	var before pairBeforeDispatch
	return errors.As(err, &before)
}

func pairRequestPreDispatch(err error) bool {
	var dial *net.OpError
	var dns *net.DNSError
	return safePairTrust(err) != nil || errors.As(err, &dns) ||
		(errors.As(err, &dial) && dial.Op == "dial") ||
		errors.Is(err, http.ErrSchemeMismatch)
}

type nitroCode int

func (c nitroCode) VendorCode() string { return strconv.Itoa(int(c)) }
func (c nitroCode) Error() string      { return "NITRO error code " + c.VendorCode() }

// Do not retain a raw status body, request URL, transport error or device
// certificate reachable through errors.Unwrap.
func safePairCause(err error) error {
	var causes []error
	var status *httpx.StatusError
	if errors.As(err, &status) {
		causes = append(causes, &httpx.StatusError{Code: status.Code})
		var receipt pairReceipt
		if errors.As(err, &receipt) && receipt.code != 0 {
			causes = append(causes, nitroCode(receipt.code))
		}
	}
	if trust := safePairTrust(err); trust != nil {
		causes = append(causes, trust)
	}
	for _, marker := range []error{
		context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded,
		io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET,
		syscall.ECONNREFUSED, syscall.ECONNABORTED, syscall.EPIPE, http.ErrSchemeMismatch,
	} {
		if errors.Is(err, marker) {
			causes = append(causes, marker)
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		causes = append(causes, &net.DNSError{
			Err: "DNS lookup failed", IsTimeout: dns.IsTimeout, IsTemporary: dns.IsTemporary, IsNotFound: dns.IsNotFound,
		})
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && !errors.Is(errors.Join(causes...), context.DeadlineExceeded) {
		causes = append(causes, context.DeadlineExceeded)
	}
	if len(causes) == 0 {
		return devmsg.Own("certificate-key request or response failed")
	}
	return errors.Join(causes...)
}

func safePairTrust(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
	}
	if _, ok := pairTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := pairTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := pairTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := pairTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := pairTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := pairTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := pairTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

func pairTrustAs[T error, P interface {
	*T
	error
}](err error) (T, bool) {
	var value T
	if errors.As(err, &value) {
		return value, true
	}
	var pointer P
	if errors.As(err, &pointer) && pointer != nil {
		return *pointer, true
	}
	return value, false
}
