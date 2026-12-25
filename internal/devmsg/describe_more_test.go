package devmsg

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
)

type fakeRedirect struct{}

func (fakeRedirect) Error() string         { return "refusing redirect to fake.example" }
func (fakeRedirect) RedirectRefused() bool { return true }

// Failures on certpush's own side get words that say what to look at,
// not "network error".
func TestSafeNamesOwnSideFailures(t *testing.T) {
	wrap := func(err error) error { return &url.Error{Op: "Post", URL: "https://device.example/x", Err: err} }
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"untrusted":      {wrap(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), "isn't trusted"},
		"unknown CA":     {wrap(x509.UnknownAuthorityError{}), "isn't trusted"},
		"wrong name":     {wrap(x509.HostnameError{Host: "x"}), "doesn't name the address"},
		"redirect":       {wrap(fakeRedirect{}), "redirected to another address, refused"},
		"refused":        {wrap(&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}), "connection refused"},
		"host not found": {wrap(&net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}), "host name not found"},
		"in an upload":   {Upload("upload", fmt.Errorf("fake: %w", wrap(x509.UnknownAuthorityError{}))), "upload: the device's certificate isn't trusted"},
	} {
		if got := Safe(c.err); !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

// Wrapped twice, certpush's own words and a hiding wrapper still keep the
// device's words out.
func TestSafeTwiceWrapped(t *testing.T) {
	inner := WithSaid(errors.New("fake device words 7c1"), "step refused", "fake device words 7c1")
	for name, err := range map[string]error{
		"own over said":  Wrap("outer step", fmt.Errorf("middle: %w", inner)),
		"hidden twice":   Rewritten(Rewritten(errors.New("fake device words 7c1"), func(string) string { return "x" }), func(string) string { return "y" }),
		"also over said": Also(inner, "retry", inner),
	} {
		var s interface{ SafeError() string }
		got := Safe(err)
		if errors.As(err, &s) {
			got = s.SafeError()
		}
		if strings.Contains(got, "7c1") {
			t.Errorf("%s: %q holds the device's words", name, got)
		}
	}
}
