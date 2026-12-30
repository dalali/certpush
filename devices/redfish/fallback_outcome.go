package redfish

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
	"strings"

	"github.com/dalali/certpush"
)

// Classify only the existing leaf-alone compatibility attempt. The
// Redfish CertificateService action is a write (DSP0268); neither its
// certificate type nor an interrupted reply proves replay is safe.
// https://redfish.dmtf.org/schemas/v1/DSP0268_2025.2.pdf
// The first request and the conditions for entering this fallback are
// unchanged; no additional request is made here.
func (d *Device) replaceLeafFallback(ctx context.Context, path string, body any) (bool, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return false, errors.New("redfish: could not encode replacement request")
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return false, errors.New("redfish: replacement target is not a local path")
	}
	target, err := url.Parse(d.base.String() + path)
	if err != nil || target.Scheme != d.base.Scheme || !strings.EqualFold(target.Host, d.base.Host) {
		return false, errors.New("redfish: replacement target is not a local path")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(data))
	if err != nil {
		return false, errors.New("redfish: could not prepare replacement request")
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if err := ctx.Err(); err != nil {
		return false, err
	}
	unknown := func(reason error) (bool, error) {
		if marker := ctx.Err(); marker != nil && !errors.Is(reason, marker) {
			reason = errors.Join(reason, marker)
		}
		return true, fmt.Errorf("%w: %w", certpush.ErrOutcomeUnknown, reason)
	}
	resp, err := client.Do(req)
	if err != nil {
		if trust := safeFallbackTrustFailure(err); trust != nil {
			return true, trust
		}
		return unknown(safeFallbackFailure(err))
	}
	defer resp.Body.Close()
	// DSP0266, table 11, distinguishes acceptance for asynchronous
	// processing (202) from a completed operation. Do not reset, follow a
	// task URL or replay without confirmation of the replacement.
	// https://redfish.dmtf.org/schemas/DSP0266_1.20.1.html
	if resp.StatusCode == http.StatusAccepted {
		return unknown(safeFallbackStatus(resp.StatusCode))
	}
	if resp.StatusCode >= 300 || resp.StatusCode < 200 {
		status := safeFallbackStatus(resp.StatusCode)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode < 200 {
			return unknown(status)
		}
		return true, status
	}
	// Preserve complete successful HTTP responses regardless of body
	// contents, including empty replies. Detect incomplete/oversized bodies.
	const limit = 4 << 20
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return unknown(safeFallbackFailure(err))
	}
	if n > limit {
		return unknown(errors.New("redfish: replacement reply exceeded size limit"))
	}
	return true, nil
}

// fallbackAttemptError contains only our own diagnostic text and already
// sanitized causes. SafeError keeps both attempt diagnostics when legoflow
// persists devmsg.Safe, without introducing the initial status into the
// authoritative error chain after the fallback was dispatched.
type fallbackAttemptError struct {
	message string
	cause   error
}

func (e *fallbackAttemptError) Error() string     { return e.message }
func (e *fallbackAttemptError) SafeError() string { return e.message }
func (e *fallbackAttemptError) Unwrap() error     { return e.cause }

func fallbackDiagnostic(attempted bool, reason error) error {
	label := "leaf alone"
	cause := reason
	if !attempted {
		label += " not sent"
		cause = errors.Join(safeFallbackStatus(http.StatusBadRequest), reason)
	}
	return &fallbackAttemptError{
		message: fmt.Sprintf("redfish: replace certificate: redfish: POST: HTTP 400 (%s: %s)", label, reason),
		cause:   cause,
	}
}

func safeFallbackStatus(code int) *httpError {
	message := fmt.Sprintf("redfish: POST: HTTP %d", code)
	return &httpError{status: code, msg: message, safe: message}
}

func safeFallbackFailure(err error) error {
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return errors.New("redfish: leaf replacement request or response was interrupted")
}

// A caller's TLS verification callbacks can return x509 errors directly
// rather than a tls.CertificateVerificationError. Keep these definite,
// with sanitized concrete types (no original certificates or nested errors).
func safeFallbackTrustFailure(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: errors.New("TLS certificate verification failed")}
	}
	if _, ok := fallbackTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		// HostnameError.Error dereferences its certificate. Use an empty
		// certificate rather than retaining any of the device's names.
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := fallbackTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := fallbackTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := fallbackTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := fallbackTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := fallbackTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := fallbackTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

// Standard x509 verification errors are values; custom transports can
// also return pointers to them. Match either form through wrapping.
func fallbackTrustAs[T error, P interface {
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
