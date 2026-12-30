package xcpng

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type coverageTransport func(*http.Request) (*http.Response, error)

func (f coverageTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInstallStopsWhenCoordinatorCannotIdentifyHost(t *testing.T) {
	leaf, key := testcert.SelfSignedRSA("pool.example.test")
	for _, tt := range []struct {
		name, body, want string
		status           int
	}{
		{"status", "fixture-password", "HTTP 503", http.StatusServiceUnavailable},
		{"truncated JSON", "{", "invalid response", http.StatusOK},
		{"wrong reply ID", `{"jsonrpc":"2.0","id":17,"result":"OpaqueRef:fixture"}`, "invalid JSON-RPC reply", http.StatusOK},
		{"null host", `{"jsonrpc":"2.0","id":1,"result":"OpaqueRef:NULL"}`, "missing or invalid result", http.StatusOK},
		{"non-string host", `{"jsonrpc":"2.0","id":1,"result":42}`, "missing or invalid result", http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			// The existing fake defines the documented JSON-RPC framing and
			// session endpoints. Host lookup errors below are made up.
			// https://xapi-project.github.io/new-docs/xen-api/classes/host/index.html
			f := &fakeXAPI{}
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var q request
				if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
					t.Error("invalid request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				calls = append(calls, q.Method)
				mu.Unlock()
				if q.Method == "host.get_by_uuid" {
					w.WriteHeader(tt.status)
					_, _ = io.WriteString(w, tt.body)
					return
				}
				b, _ := json.Marshal(q)
				r.Body = io.NopCloser(strings.NewReader(string(b)))
				f.ServeHTTP(w, r)
			}))
			defer s.Close()
			d, err := New(Config{BaseURL: s.URL, HostUUID: fakeUUID, Username: "fixture-admin", Password: fakePassword, HTTPClient: s.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			mu.Lock()
			defer mu.Unlock()
			wantCalls := []string{"session.login_with_password", "host.get_by_uuid", "session.logout"}
			if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), fakePassword) ||
				!reflect.DeepEqual(calls, wantCalls) {
				t.Fatalf("want sanitized %q and logout without install, got %v, %v", tt.want, err, calls)
			}
		})
	}
}

func TestInstallConnectionLossVerifiesExactLeafWithoutReplay(t *testing.T) {
	leaf, key := testcert.SelfSignedRSA("host.example.test")
	oldLeaf, oldKey := testcert.SelfSignedRSA("host.example.test")
	for _, tt := range []struct {
		name      string
		cert, key []byte
		wantErr   bool
	}{
		{"new leaf", leaf, key, false},
		{"old leaf for same name", oldLeaf, oldKey, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			served, err := tls.X509KeyPair(tt.cert, tt.key)
			if err != nil {
				t.Fatal(err)
			}
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			target.TLS = &tls.Config{Certificates: []tls.Certificate{served}}
			target.StartTLS()
			defer target.Close()
			f := &fakeXAPI{}
			coordinator := httptest.NewTLSServer(f)
			defer coordinator.Close()
			c := coordinator.Client()
			base := c.Transport
			var submissions int
			c.Transport = coverageTransport(func(r *http.Request) (*http.Response, error) {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					return nil, err
				}
				_ = r.Body.Close()
				var q request
				if err = json.Unmarshal(b, &q); err != nil {
					return nil, err
				}
				if q.Method == "host.install_server_certificate" {
					submissions++
					// Simulate a lost response from the client transport,
					// not an appliance response captured from a real host.
					return nil, io.EOF
				}
				r.Body = io.NopCloser(strings.NewReader(string(b)))
				return base.RoundTrip(r)
			})
			d, err := New(Config{BaseURL: coordinator.URL, VerifyAddr: target.Listener.Addr().String(), HostUUID: fakeUUID,
				Username: "fixture-admin", Password: fakePassword, HTTPClient: c})
			if err != nil {
				t.Fatal(err)
			}
			limit := 15 * time.Second
			if tt.wantErr {
				limit = 600 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if tt.wantErr && (err == nil || !strings.Contains(err.Error(), "before confirmation") || !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, io.EOF)) || !tt.wantErr && err != nil || submissions != 1 {
				t.Fatalf("unexpected confirmation result: %v; submitted %d times", err, submissions)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if !reflect.DeepEqual(f.log, []string{"session.login_with_password", "host.get_by_uuid", "session.logout"}) {
				t.Fatalf("wrong cleanup sequence: %v", f.log)
			}
		})
	}
}

func TestRejectInvalidCertificateChainBeforeLogin(t *testing.T) {
	f := &fakeXAPI{}
	d := build(t, f)
	leaf, key := testcert.SelfSignedRSA("host.example.test")
	err := d.Install(context.Background(), certpush.Certificate{
		CertPEM: leaf, KeyPEM: key, ChainPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
	})
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "invalid certificate chain") || len(f.log) != 0 {
		t.Fatalf("invalid chain was not rejected before network access: %v", err)
	}
}
