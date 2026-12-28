package pfsense

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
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
	}{
		{name: "exact leaf", offerNew: true, probe: true, success: true, err: os.ErrDeadlineExceeded},
		{name: "old same-name leaf", probe: true, err: context.DeadlineExceeded},
		{name: "parent canceled", offerNew: true, cancel: true, err: context.DeadlineExceeded},
		{name: "operation canceled", offerNew: true, err: context.Canceled},
		{name: "save timed out", offerNew: true, failSave: true, err: os.ErrDeadlineExceeded},
		{name: "HTTP refusal", offerNew: true, status: http.StatusForbidden},
		{name: "trust failure", offerNew: true, err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}},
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
			if !tc.success && tc.err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("lost failure cause: %v", err)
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
