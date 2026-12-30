package vcenter

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// Direct callers must supply a matching leaf and key before even logging in.
func TestInstallRejectsInvalidPairBeforeLogin(t *testing.T) {
	leaf, key := testcert.SelfSignedRSA("fixture.example.test")
	other, otherKey := rsaCert(t, "other.example.test", true)
	ecLeaf, _ := testcert.SelfSigned("fixture.example.test")
	malformed := []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
	join := func(first, second []byte) []byte {
		return append(append([]byte{}, first...), second...)
	}
	const pairError = "vcenter: a matching PEM certificate and private key are required"
	for _, tc := range []struct {
		name string
		cert certpush.Certificate
	}{
		{"different RSA PKCS#8 key", certpush.Certificate{CertPEM: leaf, KeyPEM: otherKey}},
		{"different RSA PKCS#1 key", certpush.Certificate{CertPEM: other, KeyPEM: key}},
		{"incompatible leaf key type", certpush.Certificate{CertPEM: ecLeaf, KeyPEM: key}},
		{"matching later bundled certificate", certpush.Certificate{CertPEM: join(leaf, other), KeyPEM: otherKey}},
		{"matching separate chain certificate", certpush.Certificate{CertPEM: leaf, ChainPEM: other, KeyPEM: otherKey}},
		{"missing leaf even if chain matches", certpush.Certificate{ChainPEM: other, KeyPEM: otherKey}},
		{"unreadable leaf even if chain matches", certpush.Certificate{CertPEM: []byte("synthetic invalid leaf"), ChainPEM: other, KeyPEM: otherKey}},
		{"malformed leaf DER before matching leaf", certpush.Certificate{CertPEM: join(malformed, other), KeyPEM: otherKey}},
		{"missing leaf even if root matches", certpush.Certificate{KeyPEM: otherKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusBadRequest)
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, HTTPClient: srv.Client(), RootCertPEM: other})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), tc.cert)
			if n := calls.Load(); n != 0 {
				t.Fatalf("invalid pair reached the API (%d calls)", n)
			}
			if err == nil || err.Error() != pairError {
				t.Fatal("expected fixed local validation error")
			}
		})
	}
}
