package apisix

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
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

const sslReplyLimit = 8 << 20

// A complete 200/201/204 is a synchronous resource write receipt;
// APISIX can return the stored object, so discard response content without
// parsing or recording it. This receipt does not prove the listener has
// started serving the certificate.
// https://apisix.apache.org/docs/apisix/admin-api/#ssl
// https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.4
func (d *Device) writeSSLResource(ctx context.Context, body sslResource) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return errors.New("apisix: could not encode SSL resource")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, d.endpoint, bytes.NewReader(payload))
	if err != nil {
		return errors.New("apisix: could not build SSL resource request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-KEY", d.cfg.APIKey)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("apisix: write SSL resource: %w", err)
	}
	// A PUT may be semantically idempotent, but replaying it after an
	// uncertain write is not certpush's installation policy.
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		if trust := safeSSLTrustFailure(err); trust != nil {
			return devmsg.Upload("apisix: SSL resource request failed", trust)
		}
		return sslWriteUnconfirmed(ctx, "apisix: SSL resource request failed", safeSSLTransportFailure(err))
	}
	defer resp.Body.Close()
	status := &httpx.StatusError{Code: resp.StatusCode}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, sslReplyLimit+1))
		if err != nil || n > sslReplyLimit || (resp.ContentLength > 0 && n != resp.ContentLength) || (resp.StatusCode == http.StatusNoContent && n != 0) {
			return sslWriteUnconfirmed(ctx, fmt.Sprintf("apisix: SSL resource response did not complete (HTTP %d)", resp.StatusCode), errors.Join(status, safeSSLTransportFailure(err)))
		}
		return nil
	default:
		reason := fmt.Sprintf("apisix: write SSL resource: HTTP %d", resp.StatusCode)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout {
			// Status is enough to establish rejection; don't read a body
			// which can contain upload material.
			return fmt.Errorf("apisix: write SSL resource: %w", status)
		}
		// A redirect, accepted asynchronous operation, timeout or
		// server failure cannot establish rejection or completion.
		return sslWriteUnconfirmed(ctx, reason, status)
	}
}

type sslUnconfirmed struct {
	reason string
	cause  error
}

func (e *sslUnconfirmed) Error() string {
	return e.reason + "; the SSL resource may have changed; check the resource and live listener before retrying"
}
func (e *sslUnconfirmed) SafeError() string { return e.Error() }
func (e *sslUnconfirmed) Unwrap() []error   { return []error{certpush.ErrOutcomeUnknown, e.cause} }

func sslWriteUnconfirmed(ctx context.Context, reason string, cause error) error {
	if marker := ctx.Err(); marker != nil && !errors.Is(cause, marker) {
		cause = errors.Join(cause, marker)
	}
	switch {
	case errors.Is(cause, context.Canceled):
		reason += ": " + context.Canceled.Error()
	case errors.Is(cause, context.DeadlineExceeded):
		reason += ": " + context.DeadlineExceeded.Error()
	}
	return &sslUnconfirmed{reason: reason, cause: cause}
}

// A standard TLS peer verification failure precedes the HTTP write.
// A caller's custom TLS verification callback may also return x509 errors
// directly. Preserve only safe concrete types, not certificates or names.
func safeSSLTrustFailure(err error) error {
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
	}
	if _, ok := sslTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := sslTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := sslTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := sslTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := sslTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := sslTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := sslTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

func sslTrustAs[T error, P interface {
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

// Arbitrary transports can put request or response material in their error
// strings. Keep only known safe markers and reconstructed typed causes.
func safeSSLTransportFailure(err error) error {
	if err == nil {
		return nil
	}
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns != nil {
		return &net.DNSError{Err: "DNS lookup failed", IsTimeout: dns.IsTimeout, IsTemporary: dns.IsTemporary, IsNotFound: dns.IsNotFound}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return devmsg.Own("SSL resource response was interrupted")
}
