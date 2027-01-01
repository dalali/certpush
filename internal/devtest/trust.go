package devtest

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// TrustErrors checks a provider's function that cleans the errors of a
// failed certificate check: given any kind that Go's TLS has, as a value or a
// pointer and wrapped, it has to return that kind, without the certificate
// and any text of the original, and nil for every other error.
func TrustErrors(t *testing.T, clean func(error) error) {
	t.Helper()
	const private = "private-text.example.com"
	certPEM, _ := testcert.SelfSigned(private)
	leaf, err := certpush.LeafFromPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	host := x509.HostnameError{Certificate: leaf, Host: private}
	unknown := x509.UnknownAuthorityError{Cert: leaf}
	invalid := x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired, Detail: private}
	roots := x509.SystemRootsError{Err: errors.New(private)}
	algo := x509.InsecureAlgorithmError(x509.SHA1WithRSA)
	for name, c := range map[string]struct {
		errs []error
		same func(error) bool
	}{
		"verification": {[]error{&tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{leaf}, Err: errors.New(private)}}, func(err error) bool {
			var e *tls.CertificateVerificationError
			return errors.As(err, &e) && len(e.UnverifiedCertificates) == 0
		}},
		"host name": {[]error{host, &host}, func(err error) bool {
			var e x509.HostnameError
			return errors.As(err, &e) && e.Host == "" && len(e.Certificate.Raw) == 0
		}},
		"unknown authority": {[]error{unknown, &unknown}, func(err error) bool {
			var e x509.UnknownAuthorityError
			return errors.As(err, &e) && e.Cert == nil
		}},
		"invalid": {[]error{invalid, &invalid}, func(err error) bool {
			var e x509.CertificateInvalidError
			return errors.As(err, &e) && e.Cert == nil && e.Reason == x509.Expired
		}},
		"system roots": {[]error{roots, &roots}, func(err error) bool {
			var e x509.SystemRootsError
			return errors.As(err, &e) && e.Err == nil
		}},
		"critical extension": {[]error{x509.UnhandledCriticalExtension{}, &x509.UnhandledCriticalExtension{}}, func(err error) bool {
			var e x509.UnhandledCriticalExtension
			return errors.As(err, &e)
		}},
		"constraint": {[]error{x509.ConstraintViolationError{}, &x509.ConstraintViolationError{}}, func(err error) bool {
			var e x509.ConstraintViolationError
			return errors.As(err, &e)
		}},
		"insecure algorithm": {[]error{algo, &algo}, func(err error) bool {
			var e x509.InsecureAlgorithmError
			return errors.As(err, &e) && e == algo
		}},
		"unsupported algorithm": {[]error{x509.ErrUnsupportedAlgorithm}, func(err error) bool {
			return errors.Is(err, x509.ErrUnsupportedAlgorithm)
		}},
	} {
		for i, e := range c.errs {
			got := clean(fmt.Errorf("%s: %w", private, e))
			if got == nil || !c.same(got) {
				t.Errorf("%s, form %d: lost its kind, or kept too much", name, i+1)
			} else if strings.Contains(got.Error(), private) {
				t.Errorf("%s, form %d: the text of the original is still there", name, i+1)
			}
		}
	}
	if clean(errors.New(private)) != nil {
		t.Error("another error counts as a failed certificate check")
	}
}
