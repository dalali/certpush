package caddy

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

const maxMutationReply = 8 << 20

// A conditional config write is one Caddy transaction. A 412 explicitly
// rejects the stale precondition; do not retry against a different config.
// The existing successful receipt is HTTP 200, not a response JSON schema.
// https://caddyserver.com/docs/api#concurrent-config-changes
func (d *Device) writeConfig(ctx context.Context, req *http.Request) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Even PUT can create an entry or insert an array element. Never
	// replay a mutation or redirect its inline private key.
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		reason := fmt.Sprintf("caddy: Admin API %s request failed", req.Method)
		if trust := safeConfigTrustFailure(err); trust != nil {
			return devmsg.Upload(reason, trust)
		}
		return configWriteUnconfirmed(ctx, reason, safeConfigTransportFailure(err))
	}
	defer resp.Body.Close()
	status := &httpx.StatusError{Code: resp.StatusCode}
	if resp.StatusCode == http.StatusPreconditionFailed {
		return fmt.Errorf("caddy: config changed since it was read; run again against the new config: %w", status)
	}
	if resp.StatusCode != http.StatusOK {
		reason := fmt.Sprintf("caddy: Admin API %s returned HTTP %d", req.Method, resp.StatusCode)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout {
			return fmt.Errorf("caddy: Admin API %s returned %w", req.Method, status)
		}
		// In particular, redirects and asynchronous acknowledgements
		// cannot establish whether the config transaction completed.
		return configWriteUnconfirmed(ctx, reason, status)
	}
	// A response can contain config or private key material. Require
	// complete bounded receipt framing without inspecting or retaining it.
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxMutationReply+1))
	if err != nil || n > maxMutationReply || (resp.ContentLength > 0 && n != resp.ContentLength) {
		return configWriteUnconfirmed(ctx, "caddy: Admin API mutation response did not complete (HTTP 200)", errors.Join(status, safeConfigTransportFailure(err)))
	}
	return nil
}

type configUnconfirmed struct {
	reason string
	cause  error
}

func (e *configUnconfirmed) Error() string {
	return e.reason + "; the config may have changed; check the TLS configuration and live listener before retrying"
}
func (e *configUnconfirmed) SafeError() string { return e.Error() }
func (e *configUnconfirmed) Unwrap() []error   { return []error{certpush.ErrOutcomeUnknown, e.cause} }

func configWriteUnconfirmed(ctx context.Context, reason string, cause error) error {
	if marker := ctx.Err(); marker != nil && !errors.Is(cause, marker) {
		cause = errors.Join(cause, marker)
	}
	switch {
	case errors.Is(cause, context.Canceled):
		reason += ": " + context.Canceled.Error()
	case errors.Is(cause, context.DeadlineExceeded):
		reason += ": " + context.DeadlineExceeded.Error()
	}
	return &configUnconfirmed{reason: reason, cause: cause}
}

// A standard TLS peer verification failure precedes the HTTP write.
// A caller's custom TLS verification callback may also return x509 errors
// directly. Preserve only safe concrete types, not certificates or names.
func safeConfigTrustFailure(err error) error {
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
	}
	if _, ok := configTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := configTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := configTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := configTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := configTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := configTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := configTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

func configTrustAs[T error, P interface {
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
func safeConfigTransportFailure(err error) error {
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
	return devmsg.Own("Admin API mutation response was interrupted")
}
