package pfsense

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
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

type bindingTimeoutTransport func(*http.Request) (*http.Response, error)

func (f bindingTimeoutTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBindingTimeoutReconcilesOnlyFinalWrite(t *testing.T) {
	const host = "fixture.example.test"
	leaf, key := testcert.SelfSigned(host)
	older, olderKey := testcert.SelfSigned(host)
	pair := func(cert, key []byte) tls.Certificate {
		t.Helper()
		p, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	newPair, oldPair := pair(leaf, key), pair(older, olderKey)
	for _, tc := range []struct {
		name                     string
		offerNew, probe, success bool
		failSave, cancel         bool
		status                   int
		err                      error
		trustAs                  func(error) bool
		transportAs              func(error) bool
	}{
		{name: "exact leaf", offerNew: true, probe: true, success: true, err: os.ErrDeadlineExceeded},
		{name: "old same-name leaf", probe: true, err: context.DeadlineExceeded},
		{name: "parent canceled", offerNew: true, cancel: true, err: context.DeadlineExceeded},
		{name: "operation canceled", offerNew: true, err: context.Canceled},
		{name: "save timed out", offerNew: true, failSave: true, err: os.ErrDeadlineExceeded},
		{name: "HTTP refusal", offerNew: true, status: http.StatusForbidden},
		{name: "trust failure", offerNew: true, err: &tls.CertificateVerificationError{Err: fmt.Errorf("%s: %w", bindingPrivate, x509.UnknownAuthorityError{})}, trustAs: hasBindingError[*tls.CertificateVerificationError]},
		{name: "direct unknown authority", offerNew: true, err: x509.UnknownAuthorityError{Cert: &x509.Certificate{DNSNames: []string{bindingPrivate}}}, trustAs: hasBindingError[x509.UnknownAuthorityError]},
		{name: "wrapped unknown authority pointer", offerNew: true, err: bindingFixtureTrustWrap(&x509.UnknownAuthorityError{Cert: &x509.Certificate{DNSNames: []string{bindingPrivate}}}), trustAs: hasBindingError[x509.UnknownAuthorityError]},
		{name: "direct hostname", offerNew: true, err: x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{bindingPrivate}}, Host: bindingPrivate}, trustAs: hasBindingError[x509.HostnameError]},
		{name: "wrapped hostname pointer", offerNew: true, err: bindingFixtureTrustWrap(&x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{bindingPrivate}}, Host: bindingPrivate}), trustAs: hasBindingError[x509.HostnameError]},
		{name: "direct certificate invalid", offerNew: true, err: x509.CertificateInvalidError{Cert: &x509.Certificate{DNSNames: []string{bindingPrivate}}, Reason: x509.Expired, Detail: bindingPrivate}, trustAs: hasBindingError[x509.CertificateInvalidError]},
		{name: "wrapped invalid certificate pointer", offerNew: true, err: bindingFixtureTrustWrap(&x509.CertificateInvalidError{Reason: x509.Expired, Detail: bindingPrivate}), trustAs: hasBindingError[x509.CertificateInvalidError]},
		{name: "system roots", offerNew: true, err: x509.SystemRootsError{Err: errors.New(bindingPrivate)}, trustAs: hasBindingError[x509.SystemRootsError]},
		{name: "wrapped system roots pointer", offerNew: true, err: bindingFixtureTrustWrap(&x509.SystemRootsError{Err: errors.New(bindingPrivate)}), trustAs: hasBindingError[x509.SystemRootsError]},
		{name: "critical extension", offerNew: true, err: x509.UnhandledCriticalExtension{}, trustAs: hasBindingError[x509.UnhandledCriticalExtension]},
		{name: "constraint violation", offerNew: true, err: x509.ConstraintViolationError{}, trustAs: hasBindingError[x509.ConstraintViolationError]},
		{name: "insecure signature", offerNew: true, err: x509.InsecureAlgorithmError(x509.MD5WithRSA), trustAs: hasBindingError[x509.InsecureAlgorithmError]},
		{name: "unsupported signature", offerNew: true, err: x509.ErrUnsupportedAlgorithm, trustAs: func(err error) bool { return errors.Is(err, x509.ErrUnsupportedAlgorithm) }},
		{name: "opaque transport refusal", offerNew: true, err: errors.New(bindingPrivate), transportAs: func(error) bool { return true }},
		{name: "DNS timeout", offerNew: true, err: &net.DNSError{Err: bindingPrivate, Name: bindingPrivate, IsTimeout: true}, transportAs: hasBindingError[*net.DNSError]},
		{name: "dial timeout", offerNew: true, err: &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}, transportAs: func(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }},
		{name: "connection refused", offerNew: true, err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, transportAs: func(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var offered atomic.Bool
			var probes atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				t.Error("probe sent an unexpected HTTP request")
				w.WriteHeader(http.StatusBadRequest)
			}))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				probes.Add(1)
				current := oldPair
				if offered.Load() {
					current = newPair
				}
				return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{current}}, nil
			}}
			srv.StartTLS()
			defer srv.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const list = "GET /api/v2/system/certificates"
			const save = "POST /api/v2/system/certificate"
			const bind = "PATCH /api/v2/system/webgui/settings"
			var got []string
			reply := func(status int, body string) (*http.Response, error) {
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			}
			client := &http.Client{Transport: bindingTimeoutTransport(func(r *http.Request) (*http.Response, error) {
				call := r.Method + " " + r.URL.Path
				got = append(got, call)
				switch call {
				case list:
					return reply(200, `{"data":[]}`)
				case save:
					if tc.failSave {
						offered.Store(tc.offerNew)
						return nil, tc.err
					}
					return reply(200, `{"data":{"refid":"fixture-ref"}}`)
				case bind:
					offered.Store(tc.offerNew)
					if tc.cancel {
						cancel()
					}
					if tc.status != 0 {
						return reply(tc.status, "synthetic private marker")
					}
					return nil, tc.err
				default:
					t.Errorf("unexpected API step: %s", call)
					return nil, errors.New("fixture rejected unexpected step")
				}
			})}
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture", WebGUI: true, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			d.settle = 450 * time.Millisecond
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			want := []string{list, save}
			if !tc.failSave {
				want = append(want, bind)
			}
			if !slices.Equal(got, want) || (probes.Load() > 0) != tc.probe || (err == nil) != tc.success {
				t.Fatalf("calls=%v, probes=%d, result=%v", got, probes.Load(), err)
			}
			var trust *tls.CertificateVerificationError
			if errors.As(tc.err, &trust) {
				var gotTrust *tls.CertificateVerificationError
				if !errors.As(err, &gotTrust) || gotTrust == trust || len(gotTrust.UnverifiedCertificates) != 0 || errors.Is(err, certpush.ErrOutcomeUnknown) {
					t.Fatal("TLS refusal was not preserved in sanitized form")
				}
				assertBindingPrivate(t, err)
			} else if tc.trustAs != nil {
				if !tc.trustAs(err) || errors.Is(err, certpush.ErrOutcomeUnknown) {
					t.Fatal("direct trust error was not preserved in sanitized form")
				}
				assertBindingPrivate(t, err)
				var unknown x509.UnknownAuthorityError
				var host x509.HostnameError
				var invalid x509.CertificateInvalidError
				var roots x509.SystemRootsError
				switch {
				case errors.As(err, &unknown):
					if unknown.Cert != nil {
						t.Fatal("raw certificate survived unknown authority")
					}
				case errors.As(err, &host):
					if host.Host != "" || host.Certificate == nil || len(host.Certificate.DNSNames) != 0 || len(host.Certificate.Raw) != 0 {
						t.Fatal("raw certificate/name survived hostname error")
					}
				case errors.As(err, &invalid):
					if invalid.Cert != nil || invalid.Detail != "" || invalid.Reason != x509.Expired {
						t.Fatal("certificate invalid marker was not sanitized")
					}
				case errors.As(err, &roots):
					if roots.Err != nil {
						t.Fatal("raw system roots error survived")
					}
				}
			} else if tc.transportAs != nil {
				if !tc.transportAs(err) {
					t.Fatal("safe transport classification lost")
				}
				assertBindingPrivate(t, err)
			} else if !tc.success && tc.err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("lost failure cause: %v", err)
			}
			if !tc.success && tc.status == 0 && tc.trustAs == nil && !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatal("interrupted mutation was not marked unknown")
			}
			if tc.probe && !tc.success && !strings.Contains(err.Error(), "new certificate") {
				t.Fatalf("stale leaf remained unreported: %v", err)
			}
			if tc.status != 0 {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status || strings.Contains(err.Error(), "synthetic private marker") {
					t.Fatalf("unsafe or missing refusal: %v", err)
				}
			}
		})
	}
}

func hasBindingError[T error](err error) bool {
	var marker T
	return errors.As(err, &marker)
}

func bindingFixtureTrustWrap(err error) error {
	return fmt.Errorf("%s: %w", bindingPrivate, err)
}
