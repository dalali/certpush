package synology

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestInstallRejectsInvalidPairBeforeLogin(t *testing.T) {
	leaf, inter, key := testcert.Issued(false, "nas.example.test")
	other, otherKey := testcert.SelfSigned("other.example.test")
	rsaLeaf, rsaKey := testcert.SelfSignedRSA("nas.example.test")
	malformed := []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
	join := func(a, b []byte) []byte { return append(append([]byte{}, a...), b...) }
	const pairError = "synology: a matching PEM certificate and private key are required"
	for _, tt := range []struct {
		name string
		cert certpush.Certificate
	}{
		{"different EC key", certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: otherKey}},
		{"incompatible RSA key", certpush.Certificate{CertPEM: leaf, KeyPEM: rsaKey}},
		{"incompatible EC key", certpush.Certificate{CertPEM: rsaLeaf, KeyPEM: key}},
		{"bundled mismatch", certpush.Certificate{CertPEM: join(leaf, inter), KeyPEM: otherKey}},
		{"matching later certificate", certpush.Certificate{CertPEM: join(leaf, other), KeyPEM: otherKey}},
		{"matching separate chain", certpush.Certificate{CertPEM: leaf, ChainPEM: other, KeyPEM: otherKey}},
		{"missing leaf", certpush.Certificate{ChainPEM: other, KeyPEM: otherKey}},
		{"unreadable leaf", certpush.Certificate{CertPEM: []byte("synthetic invalid leaf"), ChainPEM: other, KeyPEM: otherKey}},
		{"malformed leaf", certpush.Certificate{CertPEM: join(malformed, other), KeyPEM: otherKey}},
		{"unreadable key", certpush.Certificate{CertPEM: leaf, KeyPEM: []byte("synthetic invalid key")}},
		{"malformed key", certpush.Certificate{CertPEM: leaf, KeyPEM: []byte("-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----\n")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusBadRequest)
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), tt.cert)
			if n := calls.Load(); n != 0 {
				t.Fatalf("invalid pair reached DSM (%d calls)", n)
			}
			if err == nil || err.Error() != pairError {
				t.Fatal("expected fixed local validation error")
			}
		})
	}
}

func TestInstallAcceptsMatchingPairs(t *testing.T) {
	for _, tt := range []struct {
		name         string
		rsa, bundled bool
	}{
		{"ECDSA separate", false, false},
		{"ECDSA bundled", false, true},
		{"RSA separate", true, false},
		{"RSA bundled", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			leaf, inter, key := testcert.Issued(tt.rsa, "nas.example.test")
			input := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
			if tt.bundled {
				input.CertPEM = append(append([]byte{}, leaf...), inter...)
				input.ChainPEM = nil
			}
			f := &fakeDSM{certs: []string{"fixture"}, def: 0}
			srv := httptest.NewTLSServer(f)
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, Username: "fixture-admin", Password: "pw", Description: "fixture", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), input); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.importCount != 1 || f.imported["cert"] != string(leaf) || f.imported["inter_cert"] != string(inter) || f.imported["key"] != string(key) ||
				f.imported["id"] != "id0" || f.imported["desc"] != "fixture" || f.imported["as_default"] != "true" {
				t.Fatal("matching pair changed the import payload or default flag")
			}
		})
	}
}
