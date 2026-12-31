package portainer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
)

// A complete HTTP 204 acknowledges the documented SSL update. No other
// success status confirms this particular operation. Keep the existing
// bounded served-leaf reconciliation only for a dropped upload response.
// https://api-docs.portainer.io/?edition=ce&version=2.39.0
func (d *Device) writeCertificate(ctx context.Context, req *http.Request, leaf []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Portainer may restart its listener while applying the update. Never
	// replay the PUT, including on a reused connection; New refuses redirects.
	req.GetBody = nil
	resp, err := d.client.Do(req)
	if err != nil {
		const reason = "portainer: upload did not return a response"
		if trust := safeUploadTrustFailure(err); trust != nil {
			return devmsg.Upload(reason, withUploadCallerCause(ctx, trust, err))
		}
		cause := safeUploadTransportFailure(err)
		// Only a concrete standard dial failure proves no HTTP write. An
		// opaque/custom transport error does not establish that boundary.
		var op *net.OpError
		if standardUploadTransport(d.client) && errors.As(err, &op) && op != nil && op.Op == "dial" {
			return devmsg.Upload(reason, withUploadCallerCause(ctx, cause, err))
		}
		failed := uploadUnconfirmed(ctx, reason, cause)
		if httpx.ConnectionDropped(err) && ctx.Err() == nil {
			// The upload may have worked. Reconcile the exact leaf on a
			// fresh connection without ever issuing another upload.
			base := &url.URL{Scheme: "https", Host: d.addr}
			return served.Within(ctx, d.settle, base, leaf, failed)
		}
		return failed
	}
	defer resp.Body.Close()
	status := &httpx.StatusError{Code: resp.StatusCode}
	if resp.StatusCode != http.StatusNoContent {
		reason := fmt.Sprintf("portainer: certificate upload failed (HTTP %d)", resp.StatusCode)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout {
			return devmsg.Wrap("portainer: certificate upload failed", status)
		}
		// Redirects (not followed), timeouts, unexpected 2xx and server
		// failures cannot establish whether the update was applied.
		// Never inspect a response body, which may contain uploaded material.
		return uploadUnconfirmed(ctx, reason, status)
	}
	// A 204 has no content (RFC 9110, section 15.3.5). A caller-supplied
	// HTTP client could expose inconsistent framing or an interrupted body.
	// Check only for the first byte and discard it; never retain device text.
	if resp.ContentLength > 0 {
		return uploadUnconfirmed(ctx, "portainer: incomplete no-content receipt (HTTP 204)", status)
	}
	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 1))
	if readErr != nil || n != 0 {
		return uploadUnconfirmed(ctx, "portainer: incomplete no-content receipt (HTTP 204)", errors.Join(status, safeUploadTransportFailure(readErr)))
	}
	return nil
}

func standardUploadTransport(client *http.Client) bool {
	if client.Transport == nil {
		_, ok := http.DefaultTransport.(*http.Transport)
		return ok
	}
	_, ok := client.Transport.(*http.Transport)
	return ok
}

type unconfirmedUpload struct {
	reason string
	cause  error
}

func (e *unconfirmedUpload) Error() string {
	msg := e.reason + "; the upload may have been applied; check the served certificate before retrying"
	if errors.Is(e.cause, context.Canceled) {
		return msg + ": " + context.Canceled.Error()
	}
	if errors.Is(e.cause, context.DeadlineExceeded) {
		return msg + ": " + context.DeadlineExceeded.Error()
	}
	return msg
}

func (e *unconfirmedUpload) SafeError() string { return e.Error() }
func (e *unconfirmedUpload) Unwrap() []error {
	return []error{certpush.ErrOutcomeUnknown, e.cause}
}

func uploadUnconfirmed(ctx context.Context, reason string, cause error) error {
	return &unconfirmedUpload{reason: reason, cause: withUploadCallerCause(ctx, cause, nil)}
}

// Preserve caller termination separately from the write disposition. Even
// a proven predispatch failure can coincide with cancellation or a deadline.
// Match only known markers; never retain the raw transport error or context
// wrapper in the safe error tree.
func withUploadCallerCause(ctx context.Context, cause, source error) error {
	caller := ctx.Err()
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded} {
		if (errors.Is(caller, marker) || errors.Is(source, marker)) && !errors.Is(cause, marker) {
			cause = errors.Join(cause, marker)
		}
	}
	return cause
}

// TLS peer verification failure occurs before an HTTP write. Keep only
// safe concrete verification types, not the peer's certificate or hostname.
func safeUploadTrustFailure(err error) error {
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
	}
	if _, ok := uploadTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := uploadTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := uploadTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := uploadTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := uploadTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := uploadTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := uploadTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

func uploadTrustAs[T error, P interface {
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

// Transport and receipt errors may contain arbitrary request details;
// preserve only known safe causes, never the original error tree.
func safeUploadTransportFailure(err error) error {
	if err == nil {
		return nil
	}
	var markers []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE, syscall.ECONNABORTED} {
		if errors.Is(err, marker) {
			markers = append(markers, marker)
		}
	}
	if len(markers) > 0 {
		return errors.Join(markers...)
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns != nil {
		return &net.DNSError{Err: "DNS lookup failed", IsTimeout: dns.IsTimeout, IsTemporary: dns.IsTemporary, IsNotFound: dns.IsNotFound}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return devmsg.Own("certificate upload response was interrupted")
}
