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
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestReplaceTLS(t *testing.T) {
	var body map[string]string
	var loggedOut bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/session":
			if u, p, _ := r.BasicAuth(); u != "administrator@vsphere.local" || p != "pw" {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`"sess-1"`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/vcenter/certificate-management/vcenter/tls":
			if r.Header.Get("vmware-api-session-id") != "sess-1" {
				w.WriteHeader(401)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.WriteHeader(204)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/session":
			loggedOut = true
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	leaf, key := rsaCert(t, "vcsa01.example.com", false)
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	root, _ := testcert.SelfSigned("Fake Root")
	d, _ := New(Config{BaseURL: srv.URL, Username: "administrator@vsphere.local", Password: "pw", RootCertPEM: root, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: append(leaf, inter...), KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(body["cert"], "BEGIN CERTIFICATE") != 1 || body["key"] != string(key) {
		t.Fatalf("cert/key not sent as expected")
	}
	if strings.Count(body["root_cert"], "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("root_cert should hold intermediate + root, got %d", strings.Count(body["root_cert"], "BEGIN CERTIFICATE"))
	}
	if !loggedOut {
		t.Fatal("session not closed")
	}
	if d.Address() != strings.TrimPrefix(srv.URL, "https://") {
		t.Fatal(d.Address())
	}
}

func TestBadLogin(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Insecure: true})
	_, key := rsaCert(t, "vcsa01.example.com", false)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("x"), KeyPEM: key}); err == nil || !strings.Contains(err.Error(), "401") {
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
