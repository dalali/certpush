package onepanel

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
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// Only the HTTPS update POST crosses the mutation boundary. The 1Panel
// envelope can report a failure even with HTTP 200 (see request's API
// references). Require a complete, unambiguous success envelope and a
// synchronous HTTP acknowledgement; a 202 only accepts processing, and a
// partial or otherwise unexpected response cannot establish completion.
// https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.3
func (d *Device) writeHTTPS(ctx context.Context, req *http.Request) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// New already refuses redirects; also remove GetBody so net/http cannot
	// replay the signed POST on a reused connection. No reconciliation,
	// retry, or additional read is attempted here.
	req.GetBody = nil
	resp, err := d.client.Do(req)
	if err != nil {
		const reason = "HTTPS update request failed"
		if trust := safeHTTPSWriteTrustFailure(err); trust != nil {
			return devmsg.Wrap(reason, withHTTPSCallerCause(ctx, trust, err))
		}
		cause := safeHTTPSWriteFailure(err)
		// Only a standard transport's concrete dial failure establishes
		// that the HTTP request was not sent. A custom transport's opaque
		// error is not proof of predispatch failure.
		var op *net.OpError
		if standardHTTPSWriteTransport(d.client) && errors.As(err, &op) && op != nil && op.Op == "dial" {
			return devmsg.Wrap(reason, withHTTPSCallerCause(ctx, cause, err))
		}
		return httpsUpdateUnconfirmed(ctx, cause)
	}
	defer resp.Body.Close()
	status := &httpx.StatusError{Code: resp.StatusCode}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		// The API envelope, not just its HTTP status, must confirm success.
	default:
		// A client refusal is explicit; do not inspect or retain its body.
		// A timeout, redirect, server error, or unexpected successful
		// status cannot establish that the update did not take effect.
		if httpClientRefusal(resp.StatusCode) {
			return status
		}
		return httpsUpdateUnconfirmed(ctx, status)
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return httpsUpdateUnconfirmed(ctx, errors.Join(status, safeHTTPSWriteFailure(err)))
	}
	if len(body) > limit || (resp.ContentLength > 0 && int64(len(body)) != resp.ContentLength) {
		return httpsUpdateUnconfirmed(ctx, errors.Join(status, devmsg.Own("incomplete or oversized API response")))
	}
	code, valid := httpsReplyCode(body)
	if !valid {
		return httpsUpdateUnconfirmed(ctx, errors.Join(status, devmsg.Own("invalid API response")))
	}
	if code == http.StatusOK {
		return nil
	}
	// Keep only the numeric API code. A complete envelope may explicitly
	// reject the request; a server or timeout code does not prove rollback.
	cause := errors.Join(status, httpsAPIError(code))
	if resp.StatusCode == http.StatusOK && httpClientRefusal(code) {
		return cause
	}
	return httpsUpdateUnconfirmed(ctx, cause)
}

func httpClientRefusal(code int) bool {
	return code >= 400 && code < 500 && code != http.StatusRequestTimeout
}

// Decode the single top-level code without interpreting device messages.
// JSON unmarshalling normally accepts duplicate object keys (including
// case-insensitive matches); conflicting or repeated response codes cannot
// be an unambiguous write receipt. Other fields remain opaque.
func httpsReplyCode(body []byte) (int, bool) {
	if !json.Valid(body) {
		return 0, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return 0, false
	}
	var code int
	found := false
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return 0, false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return 0, false
		}
		if name, ok := key.(string); ok && strings.EqualFold(name, "code") {
			if found || json.Unmarshal(value, &code) != nil {
				return 0, false
			}
			found = true
		}
	}
	return code, found && code >= 100 && code <= 599
}

type httpsAPIError int

func (e httpsAPIError) Error() string      { return fmt.Sprintf("API code %d", int(e)) }
func (e httpsAPIError) SafeError() string  { return e.Error() }
func (e httpsAPIError) VendorCode() string { return strconv.Itoa(int(e)) }

type httpsUnknown struct{ cause error }

func (e httpsUnknown) Error() string {
	return fmt.Sprintf("%s: %s", certpush.ErrOutcomeUnknown, devmsg.Safe(e.cause))
}
func (e httpsUnknown) SafeError() string { return e.Error() }
func (e httpsUnknown) Unwrap() []error   { return []error{certpush.ErrOutcomeUnknown, e.cause} }

func httpsUpdateUnconfirmed(ctx context.Context, cause error) error {
	return devmsg.Wrap("HTTPS update outcome not confirmed; check the website configuration before retrying",
		httpsUnknown{cause: withHTTPSCallerCause(ctx, cause, nil)})
}

func standardHTTPSWriteTransport(client *http.Client) bool {
	if client.Transport == nil {
		_, ok := http.DefaultTransport.(*http.Transport)
		return ok
	}
	_, ok := client.Transport.(*http.Transport)
	return ok
}

// Preserve caller termination independently of the proven write
// disposition, even where it coincides with a predispatch failure.
func withHTTPSCallerCause(ctx context.Context, cause, source error) error {
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded} {
		if (errors.Is(ctx.Err(), marker) || errors.Is(source, marker)) && !errors.Is(cause, marker) {
			cause = errors.Join(cause, marker)
		}
	}
	return cause
}

// Keep only safe verification error types; never retain peer certificate
// contents, host names, or the original transport error. A standard TLS
// peer verification failure occurs before the HTTP request.
func safeHTTPSWriteTrustFailure(err error) error {
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
	}
	if _, ok := httpsTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := httpsTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := httpsTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := httpsTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := httpsTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := httpsTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := httpsTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

func httpsTrustAs[T error, P interface {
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

// Arbitrary response/transport errors may contain request material.
// Retain known safe markers (including simultaneous ones) and reconstructed
// DNS/timeout causes only, never the original wrappers or texts.
func safeHTTPSWriteFailure(err error) error {
	if err == nil {
		return nil
	}
	var causes []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE, syscall.ECONNABORTED, http.ErrSchemeMismatch} {
		if errors.Is(err, marker) {
			causes = append(causes, marker)
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns != nil {
		causes = append(causes, &net.DNSError{Err: "DNS lookup failed", IsTimeout: dns.IsTimeout, IsTemporary: dns.IsTemporary, IsNotFound: dns.IsNotFound})
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && !errors.Is(errors.Join(causes...), context.DeadlineExceeded) {
		causes = append(causes, context.DeadlineExceeded)
	}
	if len(causes) > 0 {
		return errors.Join(causes...)
	}
	return devmsg.Own("HTTPS update response was interrupted")
}
