//go:build e2e

package legoflow

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestGenericPebbleRotationChain(t *testing.T) {
	const domain = "rotation.example.test"
	issued := func(rsaKey bool) (certpush.Certificate, []*x509.Certificate) {
		t.Helper()
		leaf, ca, _ := testcert.Issued(rsaKey, domain)
		parse := func(p []byte) *x509.Certificate {
			t.Helper()
			c, err := certpush.LeafFromPEM(p)
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		return certpush.Certificate{CertPEM: leaf, ChainPEM: ca}, []*x509.Certificate{parse(leaf), parse(ca)}
	}
	rsaCert, rsaChain := issued(true)
	ecCert, ecChain := issued(false)
	if _, ok := rsaChain[0].PublicKey.(*rsa.PublicKey); !ok {
		t.Fatal("expected RSA fixture")
	}
	if _, ok := ecChain[0].PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatal("expected ECDSA fixture")
	}
	for _, tc := range []struct {
		name         string
		chain        []*x509.Certificate
		cert         certpush.Certificate
		intermediate bool
		exact        bool
		wantErr      bool
	}{
		{"RSA complete", rsaChain, rsaCert, true, true, false},
		{"ECDSA complete", ecChain, ecCert, true, true, false},
		{"ECDSA leaf only required chain", ecChain[:1], ecCert, true, false, true},
		{"ECDSA leaf only exact chain", ecChain[:1], ecCert, false, true, true},
		{"ECDSA leaf only permitted", ecChain[:1], ecCert, false, false, false},
		{"ECDSA unrelated intermediate", []*x509.Certificate{ecChain[0], rsaChain[1]}, ecCert, true, true, true},
		{"ECDSA old RSA leaf", rsaChain, ecCert, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateRotatedChain(tc.chain, tc.cert, tc.intermediate, tc.exact); (err != nil) != tc.wantErr {
				t.Fatalf("want error=%v, got %v", tc.wantErr, err)
			}
		})
	}
}
