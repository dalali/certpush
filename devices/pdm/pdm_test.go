package pdm

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const fixtureToken = "certpush@pdm!rotate"
const fixtureSecret = "fixture-secret"

func setup(t *testing.T, handler http.Handler) (*Device, *httptest.Server) {
	t.Helper()
	s := httptest.NewTLSServer(handler)
	t.Cleanup(s.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{BaseURL: s.URL, TokenID: fixtureToken, TokenSecret: fixtureSecret, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	return d, s
}

// PDM's API schema accepts chain/key and returns certificate information
// after reload; its access-control guide documents the token header.
// https://pdm.proxmox.com/docs/api-viewer/index.html#/nodes/{node}/certificates/custom
// https://pdm.proxmox.com/docs/access-control.html#api-tokens
func TestInstallAndRenewal(t *testing.T) {
	leaf, key := testcert.SelfSigned("pdm.example.test")
	ca, _ := testcert.SelfSigned("fixture issuer")
	next, nextKey := testcert.SelfSigned("pdm.example.test")
	inputs := []certpush.Certificate{{CertPEM: leaf, ChainPEM: ca, KeyPEM: key}, {CertPEM: next, KeyPEM: nextKey}}
	var calls atomic.Int32
	d, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := int(calls.Add(1)) - 1
		if idx >= len(inputs) {
			t.Error("unexpected repeat upload")
			w.WriteHeader(500)
			return
		}
		if r.URL.Path != uploadPath || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Authorization") != "PDMAPIToken="+fixtureToken+":"+fixtureSecret {
			t.Error("incorrect method, route or headers")
		}
		var req struct {
			Certificates, Key string
			Force, Restart    bool
		}
		if e := json.NewDecoder(r.Body).Decode(&req); e != nil || req.Certificates != string(inputs[idx].FullChain()) ||
			req.Key != string(inputs[idx].KeyPEM) || !req.Force || !req.Restart {
			t.Error("incorrect upload fields")
		}
		_, _ = w.Write([]byte(`{"data":[{"filename":"api.pem","subject":"CN=pdm.example.test"}]}`))
	}))
	for _, c := range inputs {
		if e := d.Install(context.Background(), c); e != nil {
			t.Fatal(e)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("expected two uploads")
	}
}

func TestRefusalAndRedirect(t *testing.T) {
	leaf, key := testcert.SelfSigned("pdm.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	var redirected atomic.Bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Store(true) }))
	defer other.Close()
	for _, code := range []int{http.StatusUnauthorized, http.StatusBadRequest, http.StatusTemporaryRedirect, http.StatusOK} {
		d, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", other.URL)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(fixtureSecret + string(key)))
		}))
		err := d.Install(context.Background(), cert)
		if err == nil || strings.Contains(err.Error(), fixtureSecret) || strings.Contains(err.Error(), "PRIVATE KEY") {
			t.Fatal("refusal did not return a redacted error")
		}
	}
	if redirected.Load() {
		t.Fatal("redirect followed")
	}
}

func TestConfigAndLocalValidation(t *testing.T) {
	for _, s := range []string{"http://pdm.example.test", "https://pdm.example.test/path", "https://pdm.example.test:65536", "https://pdm.example.test?x=y"} {
		if _, e := New(Config{BaseURL: s, TokenID: fixtureToken, TokenSecret: fixtureSecret}); e == nil {
			t.Fatal("invalid origin accepted")
		}
	}
	for k, v := range map[string]string{"URL": "https://pdm.example.test", "TOKEN_ID": fixtureToken, "TOKEN_SECRET": fixtureSecret, "CA_FILE": ""} {
		t.Setenv("CERTPUSH_PDM_"+k, v)
	}
	c, e := ConfigFromEnv()
	if e != nil {
		t.Fatal(e)
	}
	d, e := New(c)
	if e != nil || d.Name() != "pdm" || d.Address() != "pdm.example.test:8443" {
		t.Fatal("incorrect device address")
	}
	if e := d.Install(context.Background(), certpush.Certificate{}); e == nil {
		t.Fatal("invalid material accepted")
	}
	t.Setenv("CERTPUSH_PDM_TOKEN_ID", "")
	if _, e := ConfigFromEnv(); e == nil {
		t.Fatal("missing token accepted")
	}
}

func TestTrustAndDisconnect(t *testing.T) {
	leaf, key := testcert.SelfSigned("pdm.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	var seen atomic.Int32
	d, s := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	bare, e := New(Config{BaseURL: s.URL, TokenID: fixtureToken, TokenSecret: fixtureSecret})
	if e != nil {
		t.Fatal(e)
	}
	if e := bare.Install(context.Background(), cert); e == nil || seen.Load() != 0 {
		t.Fatal("untrusted TLS reached handler")
	}
	d.settle = 100 * time.Millisecond
	if e := d.Install(context.Background(), cert); e == nil || !strings.Contains(e.Error(), "before retrying") || seen.Load() != 1 {
		t.Fatal("disconnect should not retry or claim success")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e := d.Install(ctx, cert); !errors.Is(e, context.Canceled) || seen.Load() != 1 {
		t.Fatal("cancelled upload was not reported as cancelled or reached the server")
	}
}

func TestDroppedUploadConfirmsExactLeafWithoutReplay(t *testing.T) {
	const name = "pdm.example.test"
	oldPEM, oldKey := testcert.SelfSigned(name)
	nextPEM, nextKey := testcert.SelfSigned(name)
	oldPair, err := tls.X509KeyPair(oldPEM, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	nextPair, err := tls.X509KeyPair(nextPEM, nextKey)
	if err != nil {
		t.Fatal(err)
	}
	var next atomic.Bool
	var uploads atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploads.Add(1)
		if r.URL.Path != uploadPath || r.Method != http.MethodPost {
			t.Error("unexpected upload request")
		}
		next.Store(true)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		pair := oldPair
		if next.Load() {
			pair = nextPair
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
	}}
	s.StartTLS()
	defer s.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, oldPEM, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{BaseURL: s.URL, TokenID: fixtureToken, TokenSecret: fixtureSecret, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	d.client.Transport.(*http.Transport).TLSClientConfig.ServerName = name
	d.settle = time.Second
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: nextPEM, KeyPEM: nextKey}); err != nil {
		t.Fatal(err)
	}
	if uploads.Load() != 1 {
		t.Fatal("certificate upload was replayed")
	}
}

func TestUnconfirmedSuccessfulStatusPreservesUnknownOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		truncated  bool
	}{
		{"malformed response", "fake private reply", false},
		{"missing result", "{}", false},
		{"truncated response", "{", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			d, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if tc.truncated {
					w.Header().Set("Content-Length", "100")
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.body))
			}))
			leaf, key := testcert.SelfSigned("pdm.example.test")
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), "fake private reply") || calls.Load() != 1 {
				t.Fatalf("want a safe unknown outcome after one upload, got %v", err)
			}
		})
	}
}
