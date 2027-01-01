package raritan

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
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

// The public binding guide documents the numeric upload outcomes, not their HTTP framing:
// https://help.servertech.com/json-rpc/4.3.14/md_python-json-rpc.html
func TestInstall(t *testing.T) {
	for _, test := range []struct {
		name                             string
		upload                           int
		readbackMismatch, redirect       bool
		install                          int
		activation, badUpload, wantError string
		activationHTTP, unknown          bool
	}{
		{name: "first install and renewal"},
		{name: "pending conflict", upload: 2},
		{name: "bad key", upload: 3},
		{name: "bad certificate", upload: 4, wantError: "rejected the certificate"},
		{name: "bad pair", upload: 5, wantError: "as a pair"},
		{name: "unknown upload code", unknown: true, upload: 91, wantError: "upload outcome is unconfirmed"},
		{name: "bad upload status", unknown: true, badUpload: "test-secret-marker", wantError: "upload outcome is unconfirmed"},
		{name: "short activation response", unknown: true, activation: "{", wantError: "invalid activation response"},
		{name: "mismatched activation id", unknown: true, activation: `{"id":2,"result":{"_ret_":0}}`, wantError: "invalid activation response"},
		{name: "activation missing result", unknown: true, activation: `{"id":1,"result":{}}`, wantError: "missing activation result"},
		{name: "activation RPC failure", unknown: true, activation: `{"id":1,"error":{"code":-1,"message":"test-secret-marker"}}`, wantError: "activation RPC error is unconfirmed"},
		{name: "activation HTTP failure", unknown: true, activationHTTP: true, wantError: "activation outcome unknown"},
		{name: "mismatched pending leaf", readbackMismatch: true, unknown: true},
		{name: "rejected activation", install: 203},
		{name: "unknown activation return", install: 2, unknown: true, wantError: "unrecognized activation result"},
		{name: "redirect not replayed", redirect: true, unknown: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls []string
			var staged, want, key []byte
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("followed redirect") }))
			defer target.Close()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				user, pass, ok := r.BasicAuth()
				if !ok || user != "test-admin" || pass != "test-password" {
					t.Error("missing authentication")
				}
				calls = append(calls, r.Method+" "+r.URL.RequestURI())
				switch r.URL.Path {
				case uploadPath:
					if test.redirect {
						http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
						return
					}
					if err := r.ParseMultipartForm(1 << 20); err != nil {
						t.Error(err)
						w.WriteHeader(400)
						return
					}
					wantFiles := map[string][]byte{"cert_file": want, "key_file": key}
					if len(r.MultipartForm.File) != len(wantFiles) {
						t.Error("unexpected multipart entries")
					}
					for name, data := range wantFiles {
						p, h, e := r.FormFile(name)
						if e != nil {
							t.Error(e)
							continue
						}
						got, e := io.ReadAll(p)
						p.Close()
						if e != nil || string(got) != string(data) || h.Header.Get("Content-Type") != "application/octet-stream" {
							t.Error("incorrect multipart contents")
						}
					}
					staged = append([]byte(nil), want...)
					if test.badUpload != "" {
						fmt.Fprint(w, test.badUpload)
						return
					}
					fmt.Fprintf(w, "%d\n", test.upload)
				case "/cgi-bin/server_ssl_cert_download.cgi":
					if r.URL.Query().Get("tag") != "new_cert" {
						t.Error("unexpected download tag")
					}
					if test.readbackMismatch {
						staged, _ = testcert.SelfSigned("other.example.test")
					}
					w.Write(staged)
				case "/server_ssl_cert":
					var req struct {
						ID     int
						Method string
						Params map[string]any
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Method != "installPendingKeyPair" || req.Params == nil || len(req.Params) != 0 {
						t.Error("incorrect activation RPC")
					}
					if test.activationHTTP {
						http.Error(w, "test-secret-marker", http.StatusBadGateway)
						return
					}
					if test.activation != "" {
						fmt.Fprint(w, test.activation)
						return
					}
					fmt.Fprintf(w, `{"id":%d,"result":{"_ret_":%d}}`, req.ID, test.install)
				default:
					t.Error("unexpected request")
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			ca := filepath.Join(t.TempDir(), "trust.pem")
			if e := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); e != nil {
				t.Fatal(e)
			}
			d, e := New(Config{BaseURL: srv.URL, Username: "test-admin", Password: "test-password", CAFile: ca})
			if e != nil {
				t.Fatal(e)
			}
			d.settle = 100 * time.Millisecond
			for i := 0; i < 2; i++ {
				leaf, p := testcert.SelfSigned("pdu.example.test")
				c := certpush.Certificate{CertPEM: leaf, ChainPEM: leaf, KeyPEM: p}
				want, key = c.FullChain(), p
				calls = nil
				e = d.Install(context.Background(), c)
				exp := []string{"POST " + uploadPath}
				if test.upload == 0 && !test.redirect && test.badUpload == "" {
					exp = append(exp, "GET "+pendingPath)
					if !test.readbackMismatch {
						exp = append(exp, "POST /server_ssl_cert")
					}
				}
				if fmt.Sprint(calls) != fmt.Sprint(exp) {
					t.Fatalf("calls %v want %v", calls, exp)
				}
				if test.wantError != "" && (e == nil || !strings.Contains(e.Error(), test.wantError) || strings.Contains(e.Error(), "test-secret-marker")) {
					t.Fatalf("expected sanitized %q error, got %v", test.wantError, e)
				}
				if errors.Is(e, certpush.ErrOutcomeUnknown) != test.unknown {
					t.Fatalf("want unknown outcome %t, got %v", test.unknown, e)
				}
				if e != nil && strings.Count(e.Error(), "certificate upload") > 1 {
					t.Fatalf("the step is named twice: %v", e)
				}
				failed := test.wantError != "" || test.upload != 0 || test.install != 0 || test.readbackMismatch || test.redirect
				if failed != (e != nil) {
					t.Fatalf("unexpected install result %v", e)
				}
				if failed {
					return
				}
			}
		})
	}
}

func TestRequiresTrustedHTTPS(t *testing.T) {
	if _, e := New(Config{BaseURL: "http://pdu.example.test", Username: "test-admin", Password: "test-password"}); e == nil {
		t.Fatal("accepted plaintext")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("connected to untrusted server") }))
	defer srv.Close()
	d, e := New(Config{BaseURL: srv.URL, Username: "test-admin", Password: "test-password"})
	if e != nil {
		t.Fatal(e)
	}
	cert, key := testcert.SelfSigned("pdu.example.test")
	if e = d.Install(context.Background(), certpush.Certificate{CertPEM: cert, KeyPEM: key}); e == nil || errors.Is(e, certpush.ErrOutcomeUnknown) {
		t.Fatal("accepted untrusted server")
	}
}

func TestInvalidConfigAndCertificate(t *testing.T) {
	for _, tc := range []struct{ name, origin, user, ca, want string }{
		{"invalid port", "https://pdu.example.test:65536", "test", "", "invalid HTTPS port"},
		{"missing credentials", "https://pdu.example.test", "", "", "username and password"},
		{"missing CA", "https://pdu.example.test", "test", "absent.pem", "cannot read trusted CA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := ""
			if tc.ca != "" {
				ca = filepath.Join(t.TempDir(), tc.ca)
			}
			_, err := New(Config{BaseURL: tc.origin, Username: tc.user, Password: "test", CAFile: ca})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
	d, err := New(Config{BaseURL: "https://127.0.0.1", Username: "test", Password: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Install(context.Background(), certpush.Certificate{}); err == nil || !strings.Contains(err.Error(), "matching private key") {
		t.Fatalf("expected PEM validation failure, got %v", err)
	}
}

func TestUnknownUploadChecksActiveLeafWithoutActivating(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != uploadPath {
			t.Error("unclear upload must not trigger another management request")
		}
		_, _ = fmt.Fprint(w, "fixture: unreadable outcome")
	}))
	defer s.Close()
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	keyDER, err := x509.MarshalPKCS8PrivateKey(s.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	ca := filepath.Join(t.TempDir(), "trust.pem")
	if err := os.WriteFile(ca, leaf, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{BaseURL: s.URL, Username: "test-admin", Password: "test-password", CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	d.settle = time.Second
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatal("unknown response caused additional management calls")
	}
}
