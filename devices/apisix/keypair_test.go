package apisix

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// A direct library caller can supply an unreadable or mismatched key even
// when the leaf is valid for SNI. Reject it before the resource is replaced.
func TestInstallRejectsInvalidPairBeforeAdminAPI(t *testing.T) {
	leaf, inter, key := testcert.Issued(false, "site.example.test")
	other, otherKey := testcert.SelfSigned("other.example.test")
	rsaLeaf, rsaKey := testcert.SelfSignedRSA("site.example.test")
	bundled := append(append([]byte{}, leaf...), inter...)
	const pairError = "apisix: a matching PEM certificate and private key are required"
	const invalidLeaf = "apisix: invalid leaf certificate"
	for _, tc := range []struct {
		name string
		cert certpush.Certificate
		want string
	}{
		{"different ECDSA key", certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: otherKey}, pairError},
		{"different key type", certpush.Certificate{CertPEM: leaf, KeyPEM: rsaKey}, pairError},
		{"different key type RSA leaf", certpush.Certificate{CertPEM: rsaLeaf, KeyPEM: key}, pairError},
		{"bundled mismatch", certpush.Certificate{CertPEM: bundled, KeyPEM: otherKey}, pairError},
		{"matching later bundled certificate", certpush.Certificate{CertPEM: append(append([]byte{}, leaf...), other...), KeyPEM: otherKey}, pairError},
		{"matching separate chain certificate", certpush.Certificate{CertPEM: leaf, ChainPEM: other, KeyPEM: otherKey}, pairError},
		{"unreadable key", certpush.Certificate{CertPEM: leaf, KeyPEM: []byte("synthetic invalid key")}, pairError},
		{"malformed key DER", certpush.Certificate{CertPEM: leaf, KeyPEM: []byte("-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----\n")}, pairError},
		{"missing key", certpush.Certificate{CertPEM: leaf}, "apisix: a private key is required"},
		{"missing leaf even if chain matches", certpush.Certificate{ChainPEM: other, KeyPEM: otherKey}, invalidLeaf},
		{"unreadable leaf even if chain matches", certpush.Certificate{CertPEM: []byte("synthetic invalid leaf"), ChainPEM: other, KeyPEM: otherKey}, invalidLeaf},
		{"malformed leaf DER even if chain matches", certpush.Certificate{CertPEM: []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"), ChainPEM: other, KeyPEM: otherKey}, invalidLeaf},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-admin-key", SSLID: "fixture",
				VerifyAddr: "listener.example.test:9443", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), tc.cert)
			if n := calls.Load(); n != 0 {
				t.Fatalf("invalid pair reached the Admin API (%d calls)", n)
			}
			if err == nil || err.Error() != tc.want {
				t.Fatal("expected fixed local validation error")
			}
		})
	}
}

// Test the exact full chain and key payload for both supported key types,
// including separately supplied and bundled intermediates.
func TestInstallAcceptsValidPairs(t *testing.T) {
	for _, tc := range []struct {
		name         string
		rsa, bundled bool
	}{
		{"ECDSA separate", false, false},
		{"ECDSA bundled", false, true},
		{"RSA separate", true, false},
		{"RSA bundled", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf, inter, key := testcert.Issued(tc.rsa, "API.Example.Test.", "api.example.test", "*.Example.Test")
			input := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
			if tc.bundled {
				input.CertPEM = append(append([]byte{}, leaf...), inter...)
				input.ChainPEM = nil
			}
			requests := make(chan sslResource, 1)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPut || r.URL.Path != "/apisix/admin/ssls/fixture" ||
					r.Header.Get("X-API-KEY") != "fixture-admin-key" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("wrong SSL resource method, path, or headers")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var body sslResource
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error("could not decode SSL resource")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				select {
				case requests <- body:
				default:
					t.Error("unexpected extra SSL write")
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-admin-key", SSLID: "fixture",
				VerifyAddr: "listener.example.test:9443", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), input); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-requests:
				if got.Cert != string(input.FullChain()) || got.Key != string(key) ||
					!reflect.DeepEqual(got.SNIs, []string{"api.example.test", "*.example.test"}) {
					t.Fatal("valid pair changed the certificate, key or SNI payload")
				}
			default:
				t.Fatal("missing SSL write")
			}
		})
	}
}

// Pair preflight is not a chain trust check or a change of API-side chain
// validation. Preserve the payload and the device's existing refusal path.
func TestInstallMalformedIntermediateRetainsAdminRefusal(t *testing.T) {
	leaf, inter, key := testcert.Issued(false, "site.example.test")
	malformed := []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
	for _, bundled := range []bool{false, true} {
		name := "separate"
		if bundled {
			name = "bundled"
		}
		t.Run(name, func(t *testing.T) {
			input := certpush.Certificate{CertPEM: leaf, ChainPEM: append(append([]byte{}, inter...), malformed...), KeyPEM: key}
			if bundled {
				input.CertPEM = append(append([]byte{}, leaf...), input.ChainPEM...)
				input.ChainPEM = nil
			}
			calls := 0
			d, err := New(Config{BaseURL: "https://apisix.example.test", APIKey: "fixture-admin-key", SSLID: "fixture",
				VerifyAddr: "listener.example.test:9443", HTTPClient: &http.Client{
					Transport: coverageTransport(func(r *http.Request) (*http.Response, error) {
						calls++
						defer r.Body.Close()
						var body sslResource
						if err := json.NewDecoder(r.Body).Decode(&body); err != nil ||
							body.Cert != string(input.FullChain()) || body.Key != string(key) {
							t.Error("chain or key payload changed")
						}
						return &http.Response{StatusCode: http.StatusBadRequest, Status: "400 Bad Request",
							Header: make(http.Header), Body: io.NopCloser(strings.NewReader("synthetic private detail"))}, nil
					}),
				}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), input)
			if calls != 1 || err == nil || err.Error() != "apisix: write SSL resource: HTTP 400" {
				t.Fatal("expected one API refusal with sanitized HTTP status")
			}
		})
	}
}
