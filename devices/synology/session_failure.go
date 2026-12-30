package synology

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"syscall"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// A post-login read or logout carries a session ID in the URL and a token
// in a header. Do not return the raw URL, reply or nested transport error:
// redacting its text alone can either expose private data or lose its type.
// This is not a certificate mutation; keep the failure definite.
func safeSessionFailure(ctx context.Context, err error) error {
	cause := safeSynologyCause(err)
	if marker := ctx.Err(); marker != nil && !errors.Is(cause, marker) {
		if marker == context.DeadlineExceeded {
			cause = errors.Join(marker, cause)
		} else {
			cause = errors.Join(cause, marker)
		}
	}
	if cause == nil {
		return devmsg.Own("request failed")
	}
	return cause
}

// Project the transport's safe typed causes without retaining any original
// wrapper or message. This also supports the import outcome path.
func safeSynologyCause(err error) error {
	var causes []error
	// Renewal recognizes timeouts through errors.As(net.Error), which
	// returns the first matching cause. Put a timeout before a concurrent
	// closed-connection or DNS marker, without discarding either.
	if sessionTimedOut(err) && !errors.Is(err, context.DeadlineExceeded) {
		causes = append(causes, importTimeout{})
	}
	for _, marker := range []error{
		context.Canceled, context.DeadlineExceeded,
		io.ErrUnexpectedEOF, io.EOF, net.ErrClosed,
		syscall.ECONNRESET, syscall.ECONNREFUSED, http.ErrSchemeMismatch,
	} {
		if errors.Is(err, marker) {
			causes = append(causes, marker)
		}
	}
	var status devmsg.HTTPStatuser
	if errors.As(err, &status) {
		causes = append(causes, &httpx.StatusError{Code: status.HTTPStatus()})
	}
	if trust := safeSessionTrust(err); trust != nil {
		causes = append(causes, trust)
	}
	var record tls.RecordHeaderError
	var recordPtr *tls.RecordHeaderError
	if errors.As(err, &record) || errors.As(err, &recordPtr) {
		causes = append(causes, tls.RecordHeaderError{Msg: "invalid TLS record"})
	}
	var redirect devmsg.RedirectRefuser
	if errors.As(err, &redirect) && redirect.RedirectRefused() {
		causes = append(causes, sessionRedirectRefused{})
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns != nil && dns.IsNotFound {
		causes = append(causes, &net.DNSError{Err: "host name not found", IsNotFound: true})
	}
	return errors.Join(causes...)
}

// A URL wrapper can report false when a further wrapper hides a timeout.
func sessionTimedOut(err error) bool {
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		return sessionTimedOut(e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, cause := range e.Unwrap() {
			if sessionTimedOut(cause) {
				return true
			}
		}
	}
	return false
}

type sessionRedirectRefused struct{}

func (sessionRedirectRefused) Error() string         { return "redirect refused" }
func (sessionRedirectRefused) RedirectRefused() bool { return true }

func safeSessionTrust(err error) error {
	// Prefer the reason inside a verification error, but keep the TLS
	// verification wrapper itself for callers that recognize it.
	var verification *tls.CertificateVerificationError
	var trust error
	if _, ok := sessionTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		trust = x509.HostnameError{Certificate: &x509.Certificate{}}
	} else if _, ok := sessionTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		trust = x509.UnknownAuthorityError{}
	} else if invalid, ok := sessionTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		trust = x509.CertificateInvalidError{Reason: invalid.Reason}
	} else if _, ok := sessionTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		trust = x509.SystemRootsError{}
	} else if _, ok := sessionTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		trust = x509.UnhandledCriticalExtension{}
	} else if _, ok := sessionTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		trust = x509.ConstraintViolationError{}
	} else if algo, ok := sessionTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		trust = algo
	} else if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		trust = x509.ErrUnsupportedAlgorithm
	}
	if errors.As(err, &verification) {
		if trust == nil {
			trust = devmsg.Own("TLS certificate verification failed")
		}
		return &tls.CertificateVerificationError{Err: trust}
	}
	return trust
}

func sessionTrustAs[T error, P interface {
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
