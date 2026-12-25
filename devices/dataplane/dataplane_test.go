package dataplane

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const fixtureName = "frontend.pem"
const fixturePass = "fixture-password"

func cfgFor(t *testing.T, s *httptest.Server) Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "api-ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return Config{BaseURL: s.URL, Username: "fixture-user", Password: fixturePass, CAFile: p,
		CertName: fixtureName, VerifyAddr: "listener.example.test:443"}
}

func TestStorageLifecycleAndFailedReload(t *testing.T) {
	a, ak := testcert.SelfSigned("ha.example.test")
	b, bk := testcert.SelfSigned("ha.example.test")
	c, ck := testcert.SelfSigned("ha.example.test")
	extra, _ := testcert.SelfSigned("ca.example.test")
	var mu sync.Mutex
	var stored []byte
	var creates, updates, versions int
	item := storagePath + "/" + fixtureName
	// HAProxy Data Plane API v3, certificate lookup, version retrieval,
	// multipart POST, text/plain PUT, and forced synchronous reload:
	// https://www.haproxy.com/documentation/haproxy-data-plane-api/tutorials/certificates/
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		u, p, ok := r.BasicAuth()
		if !ok || u != "fixture-user" || p != fixturePass {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET " + item:
			if len(stored) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			fmt.Fprint(w, `{"storage_name":"frontend.pem"}`)
			return
		case "GET " + versionPath:
			versions++
			fmt.Fprint(w, 42)
			return
		}
		if r.URL.Query().Get("force_reload") != "true" || r.URL.Query().Get("version") != "42" {
			t.Error("missing synchronous reload or configuration version")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var err error
		switch r.Method + " " + r.URL.Path {
		case "POST " + storagePath:
			f, h, e := r.FormFile("file_upload")
			if e != nil {
				t.Error("missing multipart upload")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer f.Close()
			if h.Filename != fixtureName {
				t.Error("wrong certificate filename")
			}
			stored, err = io.ReadAll(f)
			creates++
		case "PUT " + item:
			if r.Header.Get("Content-Type") != "text/plain" {
				t.Error("wrong replacement content type")
			}
			stored, err = io.ReadAll(r.Body)
			updates++
		default:
			t.Error("unexpected API call")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil {
			t.Error(err)
		}
		if _, err := tls.X509KeyPair(stored, stored); err != nil {
			t.Error("request lacks a matching PEM certificate and key")
		}
		if updates == 2 {
			http.Error(w, fixturePass, http.StatusInternalServerError)
			return
		}
		if updates == 3 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error("could not simulate interruption after writing the certificate")
				return
			}
			_ = conn.Close()
			return
		}
		if r.Method == "POST" {
			w.WriteHeader(http.StatusCreated)
		}
		fmt.Fprint(w, `{"storage_name":"frontend.pem"}`)
	}))
	defer s.Close()
	d, err := New(cfgFor(t, s))
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "dataplane" || d.Address() != "listener.example.test:443" {
		t.Fatal("wrong provider or listener")
	}
	ctx := context.Background()
	if err = d.Install(ctx, certpush.Certificate{CertPEM: a, ChainPEM: extra, KeyPEM: ak}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if !bytes.Contains(stored, a) || !bytes.Contains(stored, extra) || !bytes.Contains(stored, ak) {
		t.Error("first upload lost PEM data")
	}
	mu.Unlock()
	if err = d.Install(ctx, certpush.Certificate{CertPEM: b, KeyPEM: bk}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if !bytes.Contains(stored, b) || bytes.Contains(stored, ak) {
		t.Error("renewal did not replace the previous bundle")
	}
	mu.Unlock()
	for _, result := range []struct {
		cert, key []byte
		message   string
	}{
		{c, ck, "reload not confirmed (HTTP 500)"},
		{a, ak, "write and reload outcome unknown"},
	} {
		err = d.Install(ctx, certpush.Certificate{CertPEM: result.cert, KeyPEM: result.key})
		if err == nil || !strings.Contains(err.Error(), result.message) ||
			!strings.Contains(err.Error(), "stored certificate may have changed") ||
			!strings.Contains(err.Error(), "before retrying or restarting HAProxy") ||
			strings.Contains(err.Error(), fixturePass) {
			t.Fatalf("wanted safe reload recovery guidance, got %v", err)
		}
		mu.Lock()
		replaced := bytes.Contains(stored, result.cert)
		mu.Unlock()
		if !replaced {
			t.Fatal("test did not stage the new certificate before reload failure")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if creates != 1 || updates != 3 || versions != 4 {
		t.Fatalf("wrong number of operations: %d %d %d", creates, updates, versions)
	}
}

func TestNoUntrustedRequest(t *testing.T) {
	c, k := testcert.SelfSigned("ha.example.test")
	for _, mode := range []string{"redirect", "untrusted", "bad version", "bad credentials", "no key"} {
		t.Run(mode, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || mode == "untrusted" || mode == "no key" {
					t.Error("unexpected request")
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				switch mode {
				case "redirect":
					if r.URL.Path == "/unexpected" {
						t.Error("redirect followed")
					}
					http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
				case "bad credentials":
					http.Error(w, fixturePass, http.StatusUnauthorized)
				case "bad version":
					if r.URL.Path == versionPath {
						fmt.Fprint(w, "null")
					}
				}
			}))
			defer s.Close()
			cfg := cfgFor(t, s)
			if mode == "untrusted" {
				cfg.CAFile = ""
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			cert := certpush.Certificate{CertPEM: c, KeyPEM: k}
			if mode == "no key" {
				cert.KeyPEM = nil
			}
			if err = d.Install(context.Background(), cert); err == nil || strings.Contains(err.Error(), fixturePass) {
				t.Fatalf("expected sanitized %s failure, got %v", mode, err)
			}
		})
	}
}

func TestConfig(t *testing.T) {
	t.Setenv("CERTPUSH_DATAPLANE_URL", "https://api.example.test")
	t.Setenv("CERTPUSH_DATAPLANE_USERNAME", "fixture-user")
	t.Setenv("CERTPUSH_DATAPLANE_PASSWORD", fixturePass)
	t.Setenv("CERTPUSH_DATAPLANE_CERT_NAME", fixtureName)
	t.Setenv("CERTPUSH_DATAPLANE_CA_FILE", "")
	t.Setenv("CERTPUSH_DATAPLANE_VERIFY_ADDR", "listener.example.test:443")
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if x, e := New(cfg); e != nil || x.origin != "https://api.example.test:6443" {
		t.Fatalf("unexpected default API origin: %v", e)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.BaseURL = "http://api.example.test" },
		func(c *Config) { c.BaseURL = "https://api.example.test:65536" },
		func(c *Config) { c.CertName = "../outside.pem" },
		func(c *Config) { c.VerifyAddr = "listener.example.test" },
		func(c *Config) { c.Username = "fixture:user" },
		func(c *Config) { c.CAFile = filepath.Join(t.TempDir(), "missing") },
	} {
		bad := cfg
		mutate(&bad)
		if _, e := New(bad); e == nil {
			t.Error("invalid config accepted")
		}
	}
}
