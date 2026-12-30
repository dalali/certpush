package dataplane

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

const checkWriteState = "the stored certificate may have changed; check storage and the live listener before retrying or restarting HAProxy"

// With force_reload=true, the documented status is the synchronous reload
// acknowledgement: 201 on create and 200 on replacement. No response-body
// format is needed to establish that acknowledgement.
// https://www.haproxy.com/documentation/haproxy-data-plane-api/tutorials/certificates/
func (d *Device) writeCertificate(ctx context.Context, method, path, contentType string, body io.Reader, want int) error {
	req, err := http.NewRequestWithContext(ctx, method, d.origin+path, body)
	if err != nil {
		return devmsg.Own("dataplane: could not build certificate write request")
	}
	req.SetBasicAuth(d.username, d.password)
	req.Header.Set("Content-Type", contentType)
	if err := ctx.Err(); err != nil {
		return err
	}
	// Neither an automatic body replay nor a redirect is safe for this
	// mutation, even if the stored PEM happens to be unchanged.
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		// A standard TLS trust refusal precedes the actual HTTPS write.
		if trust := safeWriteTrustFailure(err); trust != nil {
			return devmsg.Upload("dataplane: certificate write HTTPS trust failed", trust)
		}
		return unconfirmedWrite(ctx, "dataplane: write and reload outcome unknown", safeWriteFailure(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == want {
		return nil
	}
	status := &httpx.StatusError{Code: resp.StatusCode}
	if resp.StatusCode >= 300 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout {
		return devmsg.Upload("dataplane: certificate write and reload refused", status)
	}
	// In particular, 202 acknowledges an asynchronous change, not the
	// requested synchronous reload. Unexpected 2xx, 408 and server
	// errors cannot establish that storage/reload rolled back.
	return unconfirmedWrite(ctx, fmt.Sprintf("dataplane: certificate write and reload not confirmed (HTTP %d)", resp.StatusCode), status)
}

// Keep diagnostics fixed and independent of the device body and URL. A
// buffered ambiguous response may outlive caller cancellation, so retain
// that marker alongside the original safe status or transport cause.
func unconfirmedWrite(ctx context.Context, reason string, cause error) error {
	if marker := ctx.Err(); marker != nil && !errors.Is(cause, marker) {
		cause = errors.Join(cause, marker)
	}
	return &writeUnconfirmed{reason: reason, cause: cause}
}

type writeUnconfirmed struct {
	reason string
	cause  error
}

func (e *writeUnconfirmed) Error() string     { return e.reason + "; " + checkWriteState }
func (e *writeUnconfirmed) SafeError() string { return e.Error() }
func (e *writeUnconfirmed) Unwrap() []error   { return []error{certpush.ErrOutcomeUnknown, e.cause} }

// A caller's TLS verification callbacks can return x509 errors directly
// rather than a tls.CertificateVerificationError. Keep these definite,
// with sanitized concrete types (no original certificates or nested errors).
func safeWriteTrustFailure(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
	}
	if _, ok := writeTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		// HostnameError.Error dereferences its certificate. Use an empty
		// certificate rather than retaining any of the device's names.
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := writeTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := writeTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := writeTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := writeTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := writeTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := writeTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

// Standard x509 verification errors are values; custom transports can
// also return pointers to them. Match either form through wrapping.
func writeTrustAs[T error, P interface {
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

// Keep only fixed transport markers; a raw error can expose the request URL
// or an arbitrary response from the device.
func safeWriteFailure(err error) error {
	for _, marker := range []error{
		context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded,
		io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED,
	} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return &net.DNSError{Err: "DNS lookup failed", IsTimeout: dns.IsTimeout, IsTemporary: dns.IsTemporary, IsNotFound: dns.IsNotFound}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return devmsg.Own("certificate write response was interrupted")
}
