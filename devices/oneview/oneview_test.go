package oneview

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

const token = "fixture-session-token"
const secret = "fixture-password"
const taskPath = "/rest/tasks/test-id"

func csrAndCert(t *testing.T, good bool) (string, []byte) {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ip := []net.IP{net.IPv4(127, 0, 0, 1)}
	dns := []string{"site.example.test"}
	if !good {
		dns = []string{"wrong.example.test"}
	}
	subject := pkix.Name{CommonName: "site.example.test"}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, DNSNames: dns, IPAddresses: ip}, k)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: subject, DNSNames: dns, IPAddresses: ip, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func serverDevice(t *testing.T, h http.HandlerFunc) *Device {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	p := filepath.Join(t.TempDir(), "ca.pem")
	e := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600)
	if e != nil {
		t.Fatal(e)
	}
	d, e := New(Config{BaseURL: s.URL, Username: "fixture-user", Password: secret, CAFile: p})
	if e != nil {
		t.Fatal(e)
	}
	d.pollEvery = time.Millisecond
	d.taskTimeout = 10 * time.Second
	return d
}

// Request/response shapes and status codes:
// https://support.hpe.com/docs/display/public/dp00007131en_us/index.html#appliance-certificates
// https://support.hpe.com/docs/display/public/dp00007131en_us/index.html#rest/login-sessions
func fixture(t *testing.T, handler http.HandlerFunc, logouts *atomic.Int32) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Version") != "8200" {
			t.Error("wrong API version")
		}
		switch {
		case r.URL.Path == login && r.Method == http.MethodPost:
			var in loginInput
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.Username != "fixture-user" || in.Password != secret || r.Header.Get("Auth") != "" {
				t.Error("wrong login shape")
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"sessionID": token})
		case r.URL.Path == login && r.Method == http.MethodDelete:
			if r.Header.Get("Auth") != token {
				t.Error("missing logout authentication")
			}
			logouts.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			if r.Header.Get("Auth") != token {
				t.Error("missing session authentication")
			}
			handler(w, r)
		}
	}
}

func TestCSRImportAndRenew(t *testing.T) {
	a, ac := csrAndCert(t, true)
	b, bc := csrAndCert(t, true)
	var requests, imports, polls, logouts atomic.Int32
	d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST " + csrPath:
			var p csrInput
			if json.NewDecoder(r.Body).Decode(&p) != nil || p.CN != "site.example.test" || p.SAN != "site.example.test,127.0.0.1" || p.Category != "appliance" || p.Org != "Fixture" {
				t.Error("wrong CSR fields")
			}
			i := requests.Add(1)
			val := a
			if i == 2 {
				val = b
			}
			_ = json.NewEncoder(w).Encode(pemData{val})
		case "PUT " + httpsCert:
			var p pemData
			e := json.NewDecoder(r.Body).Decode(&p)
			i := imports.Add(1)
			want := ac
			if i == 2 {
				want = bc
			}
			if e != nil || p.PEM != string(want) {
				t.Error("wrong signed PEM")
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: "Running"})
		case "GET " + taskPath:
			state := "Running"
			if polls.Add(1)%2 == 0 {
				state = "Completed"
			}
			_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: state})
		default:
			t.Error("unexpected API path")
			w.WriteHeader(http.StatusNotFound)
		}
	}, &logouts))
	req := certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"site.example.test", "127.0.0.1"}, Organization: "Fixture"}
	for _, crt := range [][]byte{ac, bc} {
		if _, e := d.GenerateCSR(context.Background(), req); e != nil {
			t.Fatal(e)
		}
		if e := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: crt}); e != nil {
			t.Fatal(e)
		}
	}
	if imports.Load() != 2 || polls.Load() != 4 || logouts.Load() != 4 {
		t.Fatal("expected two installs, each polled and logged out")
	}
}

func TestRejectWrongCSRNamesAndMismatchedKey(t *testing.T) {
	for _, good := range []bool{true, false} {
		c, _ := csrAndCert(t, good)
		_, wrong := csrAndCert(t, true)
		var logouts atomic.Int32
		d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" || r.URL.Path != csrPath {
				t.Error("unexpected API write")
			}
			_ = json.NewEncoder(w).Encode(pemData{c})
		}, &logouts))
		_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
		if !good {
			if err == nil || !strings.Contains(err.Error(), "names") {
				t.Fatal("expected SAN error")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		err = d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: wrong})
		if err == nil || !strings.Contains(err.Error(), "CSR key") {
			t.Fatal("expected mismatch without write")
		}
		if logouts.Load() != 1 {
			t.Fatal("expected one logout only")
		}
	}
}

func TestImportErrors(t *testing.T) {
	_, crt := csrAndCert(t, true)
	for _, test := range []struct{ uri, status, want string }{
		{"https://other.example.test/rest/tasks/test-id", "", "invalid task URI"},
		{"/rest/tasks/test-id?next=1", "", "invalid task URI"},
		{taskPath, "Error", "did not complete cleanly"},
		{taskPath, "Warning", "certificate may still have been installed"},
		{taskPath, "Killed", "did not complete cleanly"},
		{taskPath, "wrong resource", "different resource"},
		{taskPath, "Unknown", "unexpected import task state"},
	} {
		var logouts, puts atomic.Int32
		d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "PUT" && r.URL.Path == httpsCert {
				puts.Add(1)
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(task{URI: test.uri, State: "Running"})
				return
			}
			if test.status != "" && r.Method == "GET" && r.URL.Path == taskPath {
				uri := test.uri
				if test.status == "wrong resource" {
					uri = "/rest/tasks/unexpected"
				}
				_ = json.NewEncoder(w).Encode(task{URI: uri, State: test.status})
				return
			}
			t.Error("invalid task led to request")
			w.WriteHeader(http.StatusBadRequest)
		}, &logouts))
		e := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: crt})
		wantUnknown := test.status != "Error" && test.status != "Killed"
		if e == nil || !strings.Contains(e.Error(), test.want) || errors.Is(e, certpush.ErrOutcomeUnknown) != wantUnknown || logouts.Load() != 1 || puts.Load() != 1 {
			t.Fatal("wrong failure handling")
		}
	}
}

func TestLoginFailureRedactsBody(t *testing.T) {
	d := serverDevice(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != login || r.Method != "POST" {
			t.Error("request followed rejected login")
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, secret+" "+token)
	})
	_, e := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
	if e == nil || !strings.Contains(e.Error(), "HTTP 401") || strings.Contains(e.Error(), secret) || strings.Contains(e.Error(), token) {
		t.Fatal("wrong sanitized login error")
	}
}

func TestAcceptedImportWithRestartChecksServedLeaf(t *testing.T) {
	for _, mode := range []string{"drop", "expired session", "old leaf", "drop logout", "refused logout", "truncated response"} {
		t.Run(mode, func(t *testing.T) {
			var logouts, polls atomic.Int32
			handler := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "PUT " + httpsCert:
					w.WriteHeader(http.StatusAccepted)
					_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: "Running"})
				case "GET " + taskPath:
					polls.Add(1)
					if mode == "expired session" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					if mode == "truncated response" {
						w.Header().Set("Content-Length", "200")
						_, _ = io.WriteString(w, `{"taskState":"Running"`)
						return
					}
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
				default:
					t.Error("unexpected API request")
				}
			}, &logouts)
			d := serverDevice(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "DELETE" && r.URL.Path == login && (mode == "drop logout" || mode == "refused logout") {
					if r.Header.Get("Auth") != token {
						t.Error("missing logout authentication")
					}
					if mode == "refused logout" {
						logouts.Add(1)
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					logouts.Add(1)
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
					return
				}
				handler(w, r)
			})
			d.verificationTimeout = 10 * time.Second
			if mode == "old leaf" {
				d.verificationTimeout = 150 * time.Millisecond
			}
			ctx := context.Background()
			live, err := certpush.Served(ctx, d.address, d.hostname)
			if err != nil {
				t.Fatal(err)
			}
			newPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: live.Raw})
			if mode == "old leaf" {
				_, newPEM = csrAndCert(t, true)
			}
			err = d.ImportSigned(ctx, certpush.Certificate{CertPEM: newPEM})
			if mode == "old leaf" {
				if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "outcome unknown") {
					t.Fatalf("wanted failure without new leaf: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if polls.Load() == 0 || logouts.Load() != 1 {
				t.Fatal("expected task poll and bounded logout")
			}
		})
	}
}

// expired is a context whose end, whatever caused it, is its deadline.
type expired struct{ context.Context }

func (c expired) Err() error {
	if c.Context.Err() != nil {
		return context.DeadlineExceeded
	}
	return nil
}

// Value hides the context inside, so that contexts made from this one take
// its Err and not the one inside.
func (expired) Value(any) any { return nil }

func TestGatewayErrorsAfterAcceptedImport(t *testing.T) {
	for _, tc := range []struct {
		name                string
		status, wantPolls   int
		oldLeaf, rejectTask bool
		failPut             bool
		want                string
	}{
		{name: "bad gateway", status: http.StatusBadGateway, wantPolls: 3},
		{name: "service unavailable", status: http.StatusServiceUnavailable, wantPolls: 3},
		{name: "gateway timeout", status: http.StatusGatewayTimeout, wantPolls: 3},
		{name: "outcome unknown with old leaf", status: http.StatusServiceUnavailable, wantPolls: 3, oldLeaf: true, want: "outcome unknown"},
		{name: "explicit task error after gateway recovers", status: http.StatusServiceUnavailable, wantPolls: 2, rejectTask: true, want: "did not complete cleanly"},
		{name: "never accepted", status: http.StatusServiceUnavailable, failPut: true, want: "PUT request failed (HTTP 503)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var polls, puts, logouts atomic.Int32
			var probeClosed atomic.Bool
			// HPE documents restarting HTTPS after an accepted import.
			// A reverse proxy can report temporary HTTP gateway failures
			// while the task API is unavailable during that restart.
			d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "PUT " + httpsCert:
					puts.Add(1)
					if tc.failPut {
						http.Error(w, secret, tc.status)
						return
					}
					w.WriteHeader(http.StatusAccepted)
					_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: "Running"})
				case "GET " + taskPath:
					if polls.Add(1) == 2 && tc.rejectTask {
						_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: "Error"})
						return
					}
					http.Error(w, secret, tc.status)
				default:
					t.Error("unexpected API request")
				}
			}, &logouts))
			// Use a dedicated TLS listener for the fresh certificate check,
			// separate from the session and task API. The check closes its
			// connection after reading the peer leaf. The deadline passes at
			// that signal, rather than after a short time that a loaded
			// machine could miss. (A cancelled check is always an error.)
			backstop, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			ctx := expired{backstop}
			probe := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("certificate verification unexpectedly sent an HTTP request")
			}))
			probe.Config.ConnState = func(conn net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					if c, ok := conn.(*tls.Conn); ok && c.ConnectionState().HandshakeComplete {
						probeClosed.Store(true)
					}
					cancel()
				}
			}
			probe.StartTLS()
			defer probe.Close()
			d.address = probe.Listener.Addr().String()
			// The test context's deadline is only a backstop. The API polls
			// finish by count, and a verification finishes on close.
			d.taskTimeout = 10 * time.Second
			expected := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: probe.Certificate().Raw})
			if tc.oldLeaf {
				_, expected = csrAndCert(t, true)
			}
			err := d.ImportSigned(ctx, certpush.Certificate{CertPEM: expected})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), secret) {
				t.Fatalf("expected sanitized error containing %q, got %v", tc.want, err)
			}
			if puts.Load() != 1 || int(polls.Load()) != tc.wantPolls || logouts.Load() != 1 {
				t.Fatalf("got %d PUTs / %d polls / %d logouts", puts.Load(), polls.Load(), logouts.Load())
			}
			wantProbe := !tc.failPut && !tc.rejectTask
			if probeClosed.Load() != wantProbe {
				t.Fatalf("completed verification probe = %t, want %t", probeClosed.Load(), wantProbe)
			}
		})
	}
}

func TestLogoutFailurePreservesCSR(t *testing.T) {
	c, _ := csrAndCert(t, true)
	var logouts atomic.Int32
	f := fixture(t, func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(pemData{c}) }, &logouts)
	d := serverDevice(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "DELETE" && r.URL.Path == login {
			if r.Header.Get("Auth") != token {
				t.Error("missing logout authentication")
			}
			logouts.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, token)
			return
		}
		f(w, r)
	})
	got, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
	if err != nil || string(got) != c || d.pending == nil || logouts.Load() != 1 {
		t.Fatal("logout failure replaced confirmed CSR result")
	}
}

func TestImportAcceptedReplyUnreadable(t *testing.T) {
	_, crt := csrAndCert(t, true)
	for _, tc := range []struct {
		name, body string
		partial    bool
	}{
		{"truncated", "fixture private response", true},
		{"malformed", "fixture private response", false},
		{"oversized", strings.Repeat(" ", (2<<20)+1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logouts, puts atomic.Int32
			d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "PUT" || r.URL.Path != httpsCert {
					t.Error("unexpected import request")
					w.WriteHeader(400)
					return
				}
				puts.Add(1)
				if tc.partial {
					w.Header().Set("Content-Length", "1024")
				}
				w.WriteHeader(http.StatusAccepted)
				_, _ = io.WriteString(w, tc.body)
			}, &logouts))
			err := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt})
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), "fixture private response") || puts.Load() != 1 || logouts.Load() != 1 {
				t.Fatalf("expected sanitized unknown and exactly one PUT/logout: %v", err)
			}
		})
	}
}
