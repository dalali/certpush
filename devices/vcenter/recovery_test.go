package vcenter

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

type replacementTransport func(*http.Request) (*http.Response, error)

func (f replacementTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReplaceInterruptedVerifiesExactLeafWithoutReplay(t *testing.T) {
	const name = "vcsa01.example.com"
	leaf, key := rsaCert(t, name, false)
	next, err := tls.X509KeyPair(leaf, key)
	if err != nil {
		t.Fatal(err)
	}
	oldLeaf, oldKey := rsaCert(t, name, false)
	old, err := tls.X509KeyPair(oldLeaf, oldKey)
	if err != nil {
		t.Fatal(err)
	}

	// Synthetic responses for the documented replacement operation and a
	// restart-related appliance-management failure:
	// https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/vcenter/certificate-management/vcenter/tls/put/
	// https://knowledge.broadcom.com/external/article/392844/replacement-of-vcenter-server-certificat.html
	for _, tc := range []struct {
		name       string
		status     int
		marker     string
		switchLeaf bool
		ok         bool
		timeout    bool
		cancel     bool
		trustError bool
	}{
		{name: "connection closed after replacement", switchLeaf: true, ok: true},
		{name: "connection closed without replacement"},
		{name: "request times out with exact new leaf", timeout: true, switchLeaf: true, ok: true},
		{name: "request times out with old same-name leaf", timeout: true},
		{name: "request times out after parent cancellation", timeout: true, switchLeaf: true, cancel: true},
		{name: "TLS trust failure is not reconciled", trustError: true, switchLeaf: true},
		{name: "appliance service error after replacement", status: 500, marker: "APPLMGMT", switchLeaf: true, ok: true},
		{name: "appliance service error with old same-name leaf", status: 500, marker: "APPLMGMT"},
		{name: "ordinary server error stays an error", status: 500, switchLeaf: true},
		{name: "refusal stays an error even with marker", status: 403, marker: "APPLMGMT", switchLeaf: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var installed atomic.Bool
			var replacements, logouts atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/session":
					_ = json.NewEncoder(w).Encode("test-session")
				case r.Method == http.MethodPut && r.URL.Path == "/api/vcenter/certificate-management/vcenter/tls":
					replacements.Add(1)
					var body map[string]string
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["cert"] != string(leaf) {
						t.Error("replacement did not carry the exact intended leaf")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					installed.Store(tc.switchLeaf)
					if tc.timeout || tc.trustError {
						w.WriteHeader(http.StatusNoContent)
						return
					}
					if tc.status != 0 {
						w.WriteHeader(tc.status)
						_, _ = w.Write([]byte(tc.marker))
						return
					}
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("could not simulate the interrupted connection")
						return
					}
					_ = conn.Close()
				case r.Method == http.MethodDelete && r.URL.Path == "/api/session":
					logouts.Add(1)
					if r.Header.Get("vmware-api-session-id") != "test-session" {
						t.Error("logout did not authenticate with the open session")
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			// Choose a certificate for each handshake, including clients with no SNI.
			srv.TLS = &tls.Config{
				MinVersion: tls.VersionTLS12,
				GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
					current := old
					if installed.Load() {
						current = next
					}
					return &tls.Config{
						MinVersion:   tls.VersionTLS12,
						Certificates: []tls.Certificate{current},
					}, nil
				},
			}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			// The loopback fixture changes self-signed certificates and connects
			// by IP; each handshake sees the fixture's current leaf.
			settle := 450 * time.Millisecond
			if tc.ok {
				// An applied replacement still needs a new TLS handshake.
				// Allow scheduling time under the full race suite without
				// delaying or changing the negative cases.
				settle = 2 * time.Second
			}
			d, err := New(Config{BaseURL: srv.URL, Insecure: true, settle: settle})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.timeout || tc.trustError {
				base := d.client.Transport
				d.client.Transport = replacementTransport(func(r *http.Request) (*http.Response, error) {
					resp, err := base.RoundTrip(r)
					if err != nil || r.Method != http.MethodPut {
						return resp, err
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if tc.cancel {
						cancel()
					}
					if tc.trustError {
						return nil, &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}
					}
					if tc.ok {
						return nil, os.ErrDeadlineExceeded // net.Error timeout, not a context sentinel
					}
					return nil, context.DeadlineExceeded
				})
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if (err == nil) != tc.ok {
				t.Fatalf("replacement = %v, want success %t", err, tc.ok)
			}
			if !tc.ok && tc.status != 0 {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status {
					t.Fatalf("replacement did not preserve HTTP status %d", tc.status)
				}
			}
			if tc.timeout && !tc.ok {
				checked := strings.Contains(err.Error(), "new certificate") || strings.Contains(err.Error(), "check of the served certificate")
				if !errors.Is(err, context.DeadlineExceeded) || checked == tc.cancel {
					t.Fatalf("unexpected timeout or served check result: %v", err)
				}
			}
			if tc.trustError {
				var trust *tls.CertificateVerificationError
				if !errors.As(err, &trust) || strings.Contains(err.Error(), "new certificate") {
					t.Fatalf("TLS trust error was misclassified: %v", err)
				}
			}
			if got := replacements.Load(); got != 1 {
				t.Fatalf("sent %d replacement requests, want exactly one", got)
			}
			if got := logouts.Load(); got != 1 {
				t.Fatalf("sent %d logouts, want exactly one", got)
			}
		})
	}
}

func TestEmptyOrInvalidSessionPreventsReplacement(t *testing.T) {
	leaf, key := rsaCert(t, "device.example.com", false)
	for _, tc := range []struct{ name, body string }{
		{"empty", `""`},
		{"wrong type", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/api/session" {
					t.Error("sent a write or logout without a valid session")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			d, err := New(Config{BaseURL: srv.URL, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), "login: no session id") || requests.Load() != 1 {
				t.Fatalf("want one failed login and no other requests, got %v and %d requests", err, requests.Load())
			}
		})
	}
}

func TestInvalidKeyPreventsLogin(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := rsaCert(t, "device.example.com", false)
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  []byte
		want string
	}{
		{"missing", nil, "private key is required"},
		{"not PEM", []byte("invalid"), "private key is not PEM"},
		{"malformed DER", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1}}), "private key:"},
		{"below minimum size", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)}), "2048 to 8192 bits"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: tc.key})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("invalid key: got %v, want %q", err, tc.want)
			}
			if got := calls.Load(); got != 0 {
				t.Fatalf("invalid key triggered %d requests, want zero", got)
			}
		})
	}
}
