package adguardhome

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// fakeAGH answers like AdGuard Home's /control/tls API (openapi.yaml).
type fakeAGH struct {
	status    map[string]any
	validate  map[string]any
	saved     map[string]any
	calls     []string
	dropSave  bool
	saveError int
}

func (f *fakeAGH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if u, p, _ := r.BasicAuth(); u != "admin" || p != "pw" {
		w.WriteHeader(401)
		return
	}
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	switch r.URL.Path {
	case "/control/tls/status":
		_ = json.NewEncoder(w).Encode(f.status)
	case "/control/tls/validate":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		out := map[string]any{"valid_cert": true, "valid_chain": true, "valid_key": true, "valid_pair": true}
		for k, v := range f.validate {
			out[k] = v
		}
		_ = json.NewEncoder(w).Encode(out)
	case "/control/tls/configure":
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &f.saved)
		if f.dropSave {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		if f.saveError != 0 {
			w.WriteHeader(f.saveError)
			return
		}
		_, _ = w.Write(b)
	default:
		w.WriteHeader(404)
	}
}

func newDev(t *testing.T, f *fakeAGH) *Device {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func decode(t *testing.T, v any) string {
	b, err := base64.StdEncoding.DecodeString(v.(string))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallKeepsSettings(t *testing.T) {
	leaf, key := testcert.SelfSigned("dns.example.com")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	f := &fakeAGH{status: map[string]any{"enabled": true, "server_name": "dns.example.com", "force_https": true,
		"port_https": 8443, "port_dns_over_tls": 853, "port_dns_over_quic": 0, "serve_plain_dns": false,
		"certificate_path": "/old/cert.pem", "private_key_path": "/old/key.pem"}}
	d := newDev(t, f)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	want := "GET /control/tls/status|POST /control/tls/validate|POST /control/tls/configure"
	if strings.Join(f.calls, "|") != want {
		t.Fatalf("calls %v", f.calls)
	}
	s := f.saved
	if s["enabled"] != true || s["force_https"] != true || s["port_https"] != float64(8443) || s["port_dns_over_tls"] != float64(853) ||
		s["serve_plain_dns"] != false || s["server_name"] != "dns.example.com" {
		t.Fatalf("settings changed: %v", s)
	}
	if s["certificate_path"] != "" || s["private_key_path"] != "" || s["private_key_saved"] != false {
		t.Fatalf("file paths kept, so AdGuard Home would read the old files: %v", s)
	}
	if got := decode(t, s["certificate_chain"]); strings.Count(got, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("want leaf and intermediate, got %q", got)
	}
	if decode(t, s["private_key"]) != string(key) {
		t.Fatal("key not sent")
	}
	if d.Address() != "127.0.0.1:443" {
		t.Fatalf("address %s", d.Address())
	}
}

func TestInstallTurnsOnHTTPSOnly(t *testing.T) {
	leaf, key := testcert.SelfSigned("dns.example.com")
	f := &fakeAGH{status: map[string]any{"enabled": false, "server_name": "", "port_https": 443, "port_dns_over_tls": 853, "port_dns_over_quic": 853}}
	d := newDev(t, f)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	s := f.saved
	if s["enabled"] != true || s["server_name"] != "dns.example.com" || s["port_https"] != float64(443) ||
		s["port_dns_over_tls"] != float64(0) || s["port_dns_over_quic"] != float64(0) || s["force_https"] != false {
		t.Fatalf("saved %v", s)
	}
}

func TestInstallFailures(t *testing.T) {
	leaf, key := testcert.SelfSigned("dns.example.com")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	on := map[string]any{"enabled": true, "server_name": "dns.example.com", "port_https": 443}

	f := &fakeAGH{status: on, validate: map[string]any{"valid_pair": false, "warning_validation": "certificate does not match key"}}
	if err := newDev(t, f).Install(context.Background(), cert); err == nil || !strings.Contains(err.Error(), "pair valid false") || strings.Contains(err.Error(), "does not match") || f.saved != nil {
		t.Fatalf("refused pair: %v, saved %v", err, f.saved)
	}
	f = &fakeAGH{status: on, saveError: 400}
	if err := newDev(t, f).Install(context.Background(), cert); err == nil {
		t.Fatal("HTTP 400 on save accepted")
	}
	// Saving restarts the HTTPS server, which can drop the connection.
	f = &fakeAGH{status: on, dropSave: true}
	if err := newDev(t, f).Install(context.Background(), cert); !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("dropped connection must leave the save unconfirmed: %v", err)
	}
	f = &fakeAGH{status: on}
	d := newDev(t, f)
	d.cfg.Password = "wrong"
	if err := d.Install(context.Background(), cert); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bad login: %v", err)
	}
	if err := newDev(t, &fakeAGH{status: on}).Install(context.Background(), certpush.Certificate{CertPEM: leaf}); err == nil {
		t.Fatal("no key accepted")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_ADGUARD_URL", "http://192.168.1.2:3000")
	t.Setenv("CERTPUSH_ADGUARD_USERNAME", "admin")
	t.Setenv("CERTPUSH_ADGUARD_PASSWORD", "pw")
	t.Setenv("CERTPUSH_ADGUARD_HTTPS_PORT", "8443")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil || d.Address() != "192.168.1.2:8443" {
		t.Fatalf("%v %v", d, err)
	}
	t.Setenv("CERTPUSH_ADGUARD_HTTPS_PORT", "x")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("bad port accepted")
	}
	t.Setenv("CERTPUSH_ADGUARD_HTTPS_PORT", "")
	t.Setenv("CERTPUSH_ADGUARD_PASSWORD", "")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("missing password accepted")
	}
}

// Errors from both upload steps keep AdGuard Home's words out.
func TestUploadErrorsKeepDeviceWordsOut(t *testing.T) {
	leaf, key := testcert.SelfSigned("dns.example.com")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, step := range []string{"/control/tls/validate", "/control/tls/configure"} {
		f := &fakeAGH{status: map[string]any{"enabled": true, "server_name": "dns.example.com", "port_https": 443}}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == step {
				w.WriteHeader(400)
				_, _ = io.WriteString(w, "fake: device words 3d8a")
				return
			}
			f.ServeHTTP(w, r)
		}))
		d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: srv.Client()})
		err := d.Install(context.Background(), cert)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), "HTTP 400") || strings.Contains(err.Error(), "3d8a") {
			t.Fatalf("%s: got %v", step, err)
		}
	}
}

func TestInstallConfigureOutcome(t *testing.T) {
	leaf, key := testcert.SelfSigned("dns.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, tc := range []struct {
		name            string
		status          int
		unknown, cancel bool
	}{
		{name: "incomplete success", status: 200, unknown: true},
		{name: "definite refusal", status: 400},
		{name: "server error", status: 500, unknown: true},
		{name: "redirect is not replayed", status: 307},
		{name: "canceled after upload", cancel: true, unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := &fakeAGH{status: map[string]any{"enabled": true, "port_https": 443}}
			var writes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/control/tls/configure" {
					f.ServeHTTP(w, r)
					return
				}
				writes.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				if tc.cancel {
					cancel()
					// Wait until the transport has canceled the server request.
					// Returning immediately could send an implicit HTTP 200
					// before the client processes its cancellation.
					select {
					case <-r.Context().Done():
					case <-time.After(5 * time.Second):
						t.Error("client did not cancel the configure request")
					}
					return
				}
				if tc.status == 307 {
					w.Header().Set("Location", "/control/tls/configure")
				}
				w.Header().Set("Content-Length", "4096")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "synthetic private reply")
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, cert)
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.Canceled) != tc.cancel || strings.Contains(err.Error(), "synthetic private reply") || writes.Load() != 1 {
				t.Fatalf("wrong outcome or write count: %v, %d", err, writes.Load())
			}
		})
	}
}
