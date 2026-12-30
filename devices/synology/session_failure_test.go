package synology

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// Use synthetic transport and inventory failures with the same authentication
// and session envelope as the documented DSM fixtures.
func TestPostLoginInventoryFailureKeepsSafeCauses(t *testing.T) {
	const sid, token, body, host = "fixture-session", "fixture-token", "fixture-private-body", "nas.example.test"
	private := sid + " " + token + " " + body
	wrap := func(err error) error { return fmt.Errorf("%s: %w", private, err) }
	for _, tc := range []struct {
		name                          string
		err                           error
		status                        int
		cancel                        bool
		markers                       []error
		timeout, trust, hostname, dns bool
	}{
		{name: "dropped reply", err: wrap(io.ErrUnexpectedEOF), markers: []error{io.ErrUnexpectedEOF}},
		{name: "reset", err: wrap(syscall.ECONNRESET), markers: []error{syscall.ECONNRESET}},
		{name: "cancelled", err: wrap(context.Canceled), markers: []error{context.Canceled}},
		{name: "deadline", err: wrap(context.DeadlineExceeded), markers: []error{context.DeadlineExceeded}, timeout: true},
		{name: "nested timeout", err: wrap(fixturePrivateTimeout{}), timeout: true},
		{name: "closed and timeout", err: wrap(errors.Join(net.ErrClosed, wrap(fixturePrivateTimeout{}))), markers: []error{net.ErrClosed}, timeout: true},
		{name: "DNS and timeout", err: wrap(errors.Join(&net.DNSError{Err: private, Name: host, Server: token, IsNotFound: true}, wrap(fixturePrivateTimeout{}))), timeout: true, dns: true},
		{name: "multiple causes", err: wrap(errors.Join(io.EOF, context.Canceled, fixturePrivateTimeout{})), markers: []error{io.EOF, context.Canceled}, timeout: true},
		{name: "TLS verification", err: wrap(&tls.CertificateVerificationError{
			Err:                    x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{body}}, Host: host},
			UnverifiedCertificates: []*x509.Certificate{{DNSNames: []string{private}}},
		}), trust: true, hostname: true},
		{name: "HTTP status", status: 401},
		{name: "HTTP status after caller cancellation", status: 503, cancel: true, markers: []error{context.Canceled}},
		{name: "opaque error", err: errors.New(private)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			reply := func(status int, text string) *http.Response {
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(text))}
			}
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				method := r.URL.Query().Get("method")
				if method == "" && r.Method == http.MethodPost && len(calls) == 0 {
					method = "login"
				}
				calls = append(calls, r.Method+" "+method)
				switch method {
				case "login":
					return reply(200, `{"success":true,"data":{"sid":"`+sid+`","synotoken":"`+token+`"}}`), nil
				case "list":
					if tc.cancel {
						cancel()
					}
					if tc.err != nil {
						return nil, tc.err
					}
					return reply(tc.status, private), nil
				case "logout":
					if r.Context().Err() != nil || r.URL.Query().Get("_sid") != sid || r.Header.Get("X-SYNO-TOKEN") != token {
						t.Error("logout must release the same session independently of the original failure")
					}
					return reply(200, `{"success":true}`), nil
				default:
					return nil, errors.New("unexpected fixture request")
				}
			})
			d, err := New(Config{BaseURL: "https://" + host, Username: "fixture-user", Password: "fixture-password", HTTPClient: &http.Client{Transport: tr}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, testCert())
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatal("inventory failure is definite and must stop before import")
			}
			for _, marker := range tc.markers {
				if !errors.Is(err, marker) {
					t.Errorf("lost marker %v", marker)
				}
			}
			var status *httpx.StatusError
			if tc.status != 0 && (!errors.As(err, &status) || status.Code != tc.status || status.Body != "") {
				t.Error("lost numeric HTTP status or retained reply")
			}
			var ne net.Error
			if tc.timeout && (!errors.As(err, &ne) || !ne.Timeout()) {
				t.Error("lost timeout")
			}
			var dns *net.DNSError
			if tc.dns && (!errors.As(err, &dns) || !dns.IsNotFound || dns.Name != "" || dns.Server != "" || dns.Unwrap() != nil) {
				t.Error("lost sanitized DNS classification or retained private details")
			}
			var trust *tls.CertificateVerificationError
			if tc.trust && (!errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0) {
				t.Error("lost TLS verification type or retained certificate")
			}
			var hostname x509.HostnameError
			if tc.hostname && (!errors.As(err, &hostname) || hostname.Host != "" || hostname.Certificate == nil || len(hostname.Certificate.DNSNames) != 0) {
				t.Error("lost hostname classification or retained certificate details")
			}
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				t.Error("raw request URL error retained")
			}
			for _, detail := range []string{sid, token, body, host} {
				if strings.Contains(err.Error(), detail) || strings.Contains(devmsg.Safe(err), detail) {
					t.Error("private request or reply material retained")
				}
			}
			if !slices.Equal(calls, []string{"POST login", "GET list", "GET logout"}) {
				t.Error("failed inventory must neither repeat list nor send import")
			}
		})
	}
}

// The existing import outcome is still uncertain after a send. Its
// sanitized cause must not discard a second marker or a wrapped timeout.
func TestImportKeepsCombinedAndWrappedSessionFailures(t *testing.T) {
	const private = "fixture-private-reply SID1 TOK1"
	for _, tc := range []struct {
		name                string
		err                 error
		markers             []error
		timeout, trust, dns bool
	}{
		{name: "combined drop and cancel", err: errors.Join(context.Canceled, io.ErrUnexpectedEOF), markers: []error{context.Canceled, io.ErrUnexpectedEOF}},
		{name: "wrapped timeout", err: fixturePrivateTimeout{}, timeout: true},
		{name: "closed and timeout", err: errors.Join(net.ErrClosed, fmt.Errorf("%s: %w", private, fixturePrivateTimeout{})), markers: []error{net.ErrClosed}, timeout: true},
		{name: "DNS and timeout", err: errors.Join(&net.DNSError{Err: private, Name: private, Server: private, IsNotFound: true}, fmt.Errorf("%s: %w", private, fixturePrivateTimeout{})), timeout: true, dns: true},
		{name: "TLS verification", err: &tls.CertificateVerificationError{Err: errors.New(private)}, trust: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(&fakeDSM{})
			defer srv.Close()
			client := *srv.Client()
			tr := client.Transport
			imports := 0
			client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Query().Get("method") == "import" {
					imports++
					if r.Body != nil {
						defer r.Body.Close()
					}
					return nil, fmt.Errorf("%s: %w", private, tc.err)
				}
				return tr.RoundTrip(r)
			})
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: &client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), testCert())
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || imports != 1 {
				t.Fatal("import must remain uncertain with no replay")
			}
			for _, marker := range tc.markers {
				if !errors.Is(err, marker) {
					t.Errorf("lost marker %v", marker)
				}
			}
			var ne net.Error
			if tc.timeout && (!errors.As(err, &ne) || !ne.Timeout()) {
				t.Error("lost nested timeout")
			}
			var dns *net.DNSError
			if tc.dns && (!errors.As(err, &dns) || !dns.IsNotFound || dns.Name != "" || dns.Server != "" || dns.Unwrap() != nil) {
				t.Error("lost sanitized DNS classification or retained private details")
			}
			var trust *tls.CertificateVerificationError
			if tc.trust && (!errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0) {
				t.Error("lost sanitized TLS verification type")
			}
			checkImportPrivate(t, err)
			var raw *url.Error
			if errors.As(err, &raw) {
				t.Error("raw request URL retained")
			}
		})
	}
}

// A caller-only deadline still takes precedence over the transport's
// non-timeout net.Error, even if the transport independently reports a drop.
func TestCallerDeadlineWithClosedSessionFailure(t *testing.T) {
	for _, stage := range []string{"list", "import"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cert := testCert()
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				var calls []string
				reply := func(text string) *http.Response {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(text))}
				}
				tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.Body != nil {
						defer r.Body.Close()
					}
					method := r.URL.Query().Get("method")
					if method == "" && r.Method == http.MethodPost && len(calls) == 0 {
						method = "login"
					}
					calls = append(calls, method)
					if method == stage {
						<-r.Context().Done()
						return nil, fmt.Errorf("fixture-private-reply SID1 TOK1: %w", net.ErrClosed)
					}
					switch method {
					case "login":
						return reply(`{"success":true,"data":{"sid":"SID1","synotoken":"TOK1"}}`), nil
					case "list":
						return reply(`{"success":true,"data":{"certificates":[]}}`), nil
					case "logout":
						return reply(`{"success":true}`), nil
					default:
						return nil, errors.New("unexpected fixture request")
					}
				})
				d, err := New(Config{BaseURL: "https://nas.example.test", Username: "fixture-user", Password: "fixture-password", HTTPClient: &http.Client{Transport: tr}})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(ctx, cert)
				var ne net.Error
				if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, net.ErrClosed) || !errors.As(err, &ne) || !ne.Timeout() {
					t.Error("caller deadline and transport marker must both survive with timeout first")
				}
				if errors.Is(err, certpush.ErrOutcomeUnknown) != (stage == "import") {
					t.Error("deadline must not change the pre/post-import disposition")
				}
				want := []string{"login", "list"}
				if stage == "import" {
					want = append(want, "import")
				}
				want = append(want, "logout")
				if !slices.Equal(calls, want) {
					t.Error("unexpected request or replay after deadline")
				}
				checkImportPrivate(t, err)
			})
		})
	}
}
