package kong

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func localAdmin(t *testing.T, h http.HandlerFunc) *Device {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL + "/workspace", VerifyAddr: "gateway.example.test:8443",
		AdminToken: fixtureToken, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The local fixture uses the Certificate and SNI relationships from:
// https://developer.konghq.com/gateway/entities/certificate/
func TestKongPartiallyMissingBindingsAreReadOnly(t *testing.T) {
	f := &fakeGateway{}
	var missing atomic.Bool
	var lookups atomic.Int32
	d := localAdmin(t, func(w http.ResponseWriter, r *http.Request) {
		if missing.Load() {
			lookups.Add(1)
			if r.Method != http.MethodGet {
				t.Error("partially missing bindings triggered a write")
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/"+secondName) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
		f.ServeHTTP(w, r)
	})
	initial := certFor(firstName, secondName)
	if err := d.Install(t.Context(), initial); err != nil {
		t.Fatal(err)
	}
	missing.Store(true)
	err := d.Install(t.Context(), certFor(firstName, secondName))
	if err == nil || !strings.Contains(err.Error(), "inconsistent existing SNI bindings") || lookups.Load() != 2 {
		t.Fatal("expected both names to be read, then no certificate change")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.installed.Cert != string(initial.FullChain()) || f.installed.Key != string(initial.KeyPEM) {
		t.Fatal("a discovery error did not preserve the original material")
	}
}

// Synthetic auth and lookup failures for the documented RBAC header:
// https://developer.konghq.com/how-to/enable-rbac-with-admin-api/
func TestKongFailedLookupDoesNotWriteAndIsSanitized(t *testing.T) {
	const detail = "synthetic upstream detail"
	for _, tc := range []struct {
		name, want string
		status     int
	}{
		{"token refused", "HTTP 401", http.StatusUnauthorized},
		{"undecodable lookup", "transport or response decoding", http.StatusOK},
		{"caller cancellation", "context canceled", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var reads atomic.Int32
			d := localAdmin(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/workspace/certificates/"+firstName ||
					r.Header.Get("Kong-Admin-Token") != fixtureToken {
					t.Error("unexpected request after the failed lookup")
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				reads.Add(1)
				if tc.status == 0 {
					cancel()
					<-r.Context().Done()
					// A canceled lookup must not generate an implicit HTTP 200.
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(detail + ": " + fixtureToken))
			})
			err := d.Install(ctx, certFor(firstName))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), fixtureToken) ||
				strings.Contains(err.Error(), detail) || errors.Is(err, context.Canceled) != (tc.status == 0) ||
				reads.Load() != 1 {
				t.Fatal("expected one failed read with safe error text and preserved cancellation")
			}
		})
	}
}

func TestKongCertificateWriteDoesNotFollowRedirect(t *testing.T) {
	var writes atomic.Int32
	d := localAdmin(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/workspace/certificates/"+firstName:
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/workspace/certificates":
			writes.Add(1)
			http.Redirect(w, r, "/redirect-target", http.StatusTemporaryRedirect)
		default:
			t.Error("sent a write or credential to an unexpected destination")
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	err := d.Install(t.Context(), certFor(firstName))
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") || writes.Load() != 1 {
		t.Fatal("expected a single certificate write with the redirect refused")
	}
}

func TestKongInvalidCertificateMakesNoAdminRequest(t *testing.T) {
	d := localAdmin(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("locally invalid material reached the Admin API")
		w.WriteHeader(http.StatusInternalServerError)
	})
	mismatch := certFor(firstName)
	mismatch.KeyPEM = certFor(firstName).KeyPEM
	for _, tc := range []struct {
		name, want string
		sni        string
	}{
		{"one label", "invalid DNS SNI", "localhost"},
		{"misplaced wildcard", "invalid DNS SNI", "a.*.example.test"},
		{"unmatched key", "matching private key", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := mismatch
			if tc.sni != "" {
				pair = certFor(tc.sni)
			}
			if err := d.Install(t.Context(), pair); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatal("expected local certificate validation to stop the request")
			}
		})
	}
}
