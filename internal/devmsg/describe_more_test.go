package devmsg

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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

func TestSafeTLSFailuresAreSpecificAndRedacted(t *testing.T) {
	const private = "fixture-private-host"
	const invalidRecord = "the endpoint sent an invalid TLS record or a non-TLS response"
	const wrongName = "the device's certificate doesn't name the address used"

	cert := &x509.Certificate{DNSNames: []string{"fixture-private-san"}}
	host := x509.HostnameError{Certificate: cert, Host: private}
	header := tls.RecordHeaderError{Msg: "fixture-private-response", RecordHeader: [5]byte{'H', 'T', 'T', 'P', '/'}}
	wrap := func(cause error) error {
		return &url.Error{Op: "Post", URL: "https://" + private, Err: &net.OpError{Op: "read", Err: cause}}
	}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"record header value", wrap(header), invalidRecord},
		{"record header pointer", wrap(&header), invalidRecord},
		{"HTTPS scheme mismatch", wrap(http.ErrSchemeMismatch), "the endpoint answered with HTTP instead of HTTPS"},
		{"wrapped hostname mismatch", wrap(&tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{cert}, Err: fmt.Errorf("fixture-private-context: %w", host)}), wrongName},
		{"header and cancellation remain distinct", errors.Join(wrap(header), context.Canceled), invalidRecord + "; cancelled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Safe(tc.err); got != tc.want {
				t.Fatalf("safe summary = %q, want %q", got, tc.want)
			}
			if got := Upload("upload", tc.err); got.Error() != "upload: "+tc.want || !errors.Is(got, tc.err) {
				t.Fatalf("upload summary lost the safe text or original error: %v", got)
			}
		})
	}
	// Even when describing the complete error tree, the specific hostname
	// cause should take precedence over its generic verification wrapper.
	if got := describe(wrap(&tls.CertificateVerificationError{Err: host})); got != wrongName {
		t.Fatalf("wrapped hostname classification = %q, want %q", got, wrongName)
	}
}

func TestSafeHTTPSRequestToHTTPListener(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, strings.Replace(srv.URL, "http:", "https:", 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(err, http.ErrSchemeMismatch) {
		t.Fatalf("expected standard scheme mismatch, got %v", err)
	}
	if got := Safe(err); got != "the endpoint answered with HTTP instead of HTTPS" {
		t.Fatalf("unexpected scheme mismatch diagnostic: %q", got)
	}
}
