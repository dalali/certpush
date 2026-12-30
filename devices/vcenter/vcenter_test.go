package vcenter

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestReplaceTLS(t *testing.T) {
	leaf, key := rsaCert(t, "vcsa01.example.com", false)
	leaf8, key8 := rsaCert(t, "vcsa01.example.com", true)
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	root, _ := testcert.SelfSigned("Fake Root")
	for _, tc := range []struct {
		name           string
		chain          []byte
		root           []byte
		expired        bool
		pkcs8, bundled bool
	}{
		{name: "with root", chain: inter, root: root},
		{name: "PKCS#8 with separate chain and root", chain: inter, root: root, pkcs8: true},
		{name: "PKCS#8 with bundled chain and root", chain: inter, root: root, pkcs8: true, bundled: true},
		{name: "PKCS#1 with bundled chain and root", chain: inter, root: root, bundled: true},
		{name: "without root for an already trusted issuer"},
		{name: "expired session on PUT", expired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]string
			var calls []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls = append(calls, r.Method+" "+r.URL.Path)
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/session":
					// Broadcom vSphere Automation API: Cis Session create.
					if u, p, _ := r.BasicAuth(); u != "fixture-admin" || p != "pw" {
						t.Error("session request omitted or changed the test login")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode("sess-1")
				case r.Method == http.MethodPut && r.URL.Path == "/api/vcenter/certificate-management/vcenter/tls":
					// Broadcom vSphere Automation API: Vcenter TLS set and
					// Vcenter TLS Spec (root_cert is optional for a trusted issuer).
					if r.Header.Get("vmware-api-session-id") != "sess-1" {
						t.Error("TLS replacement did not send the session ID")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("decode TLS request: %v", err)
					}
					if tc.expired {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusUnauthorized)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"error_type": "UNAUTHENTICATED",
							"messages":   []any{},
						})
						return
					}
					w.WriteHeader(http.StatusNoContent)
				case r.Method == http.MethodDelete && r.URL.Path == "/api/session":
					// Broadcom vSphere Automation API: Cis Session delete.
					if r.Header.Get("vmware-api-session-id") != "sess-1" {
						t.Error("logout did not send the session ID")
					}
					if tc.expired {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)
			d, err := New(Config{BaseURL: srv.URL, Username: "fixture-admin", Password: "pw", RootCertPEM: tc.root, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			wantLeaf, wantKey := leaf, key
			if tc.pkcs8 {
				wantLeaf, wantKey = leaf8, key8
			}
			input := certpush.Certificate{CertPEM: wantLeaf, ChainPEM: tc.chain, KeyPEM: wantKey}
			if tc.bundled {
				input.CertPEM = append(append([]byte{}, wantLeaf...), tc.chain...)
				input.ChainPEM = nil
			}
			err = d.Install(context.Background(), input)
			if tc.expired {
				if err == nil || !strings.Contains(err.Error(), "replace certificate") || !strings.Contains(err.Error(), "401") {
					t.Fatalf("expired session on replacement: got %v, want a PUT 401 error", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			want := []string{
				"POST /api/session",
				"PUT /api/vcenter/certificate-management/vcenter/tls",
				"DELETE /api/session",
			}
			if !slices.Equal(calls, want) {
				t.Fatalf("vCenter calls = %v, want %v", calls, want)
			}
			if body["cert"] != string(wantLeaf) || body["key"] != string(wantKey) {
				t.Fatal("cert/key not sent as expected")
			}
			if len(tc.root) > 0 {
				if body["root_cert"] != string(inter)+"\n"+string(root) {
					t.Fatal("root_cert does not contain the intermediate followed by the root")
				}
			} else if _, exists := body["root_cert"]; exists {
				t.Fatal("root_cert should be absent for an already trusted issuer")
			}
			if d.Address() != strings.TrimPrefix(srv.URL, "https://") {
				t.Fatal(d.Address())
			}
		})
	}
}

func TestBadLogin(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Insecure: true})
	leaf, key := rsaCert(t, "vcsa01.example.com", false)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("got %v", err)
	}
}

// rsaCert makes a self-signed RSA certificate; pkcs8 picks the key encoding.
func rsaCert(t *testing.T, name string, pkcs8 bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	if pkcs8 {
		b, _ := x509.MarshalPKCS8PrivateKey(key)
		kb = &pem.Block{Type: "PRIVATE KEY", Bytes: b}
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(kb)
}

// vSphere supports RSA keys only (PKCS#1 or PKCS#8); an EC key from lego's
// default key type must be refused before logging in.
func TestRejectsNonRSAKeyBeforeLogin(t *testing.T) {
	called := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Username: "u", Password: "p", Insecure: true})
	leaf, ecKey := testcert.SelfSigned("vcsa01.example.com")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: ecKey})
	if err == nil || !strings.Contains(err.Error(), "RSA") || called {
		t.Fatalf("got %v, called %v", err, called)
	}
	_, p8 := rsaCert(t, "vcsa01.example.com", true)
	if err := checkKey(p8); err != nil {
		t.Fatalf("PKCS#8 RSA key should pass: %v", err)
	}
}
