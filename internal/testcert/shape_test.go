package testcert

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

func TestMake(t *testing.T) {
	names := []string{"device.example.com", "*.example.com"}
	for name, c := range map[string]struct {
		s     Shape
		chain int
	}{
		"plain":      {Shape{}, 1},
		"3072":       {Shape{Key: "rsa3072", RSACA: true, Intermediates: 3}, 3},
		"4096":       {Shape{Key: "rsa4096", OldKeyPEM: true, SignOnly: true}, 1},
		"p256":       {Shape{Key: "p256", OldKeyPEM: true}, 1},
		"p384":       {Shape{Key: "p384", WithRoot: true, Intermediates: 2}, 3},
		"p521":       {Shape{Key: "p521", Intermediates: -1}, 0},
		"ed25519":    {Shape{Key: "ed25519", NoCN: true}, 1},
		"expired":    {Shape{From: -2 * time.Hour, To: -time.Hour}, 1},
		"in subject": {Shape{OnlyCN: true}, 1},
		"other CN":   {Shape{CN: "other.example.com"}, 1},
		"no key ID":  {Shape{NoKeyID: true}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			c.s.Names = names
			leafPEM, chain, key := Make(c.s)
			pair, err := tls.X509KeyPair(append(leafPEM, chain...), key)
			if err != nil {
				t.Fatal(err)
			}
			if len(pair.Certificate) != 1+c.chain {
				t.Fatalf("%d certificates in the chain, want %d", len(pair.Certificate)-1, c.chain)
			}
			// Each certificate is signed by the next.
			var prev *x509.Certificate
			for i, der := range pair.Certificate {
				cur, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				if prev != nil {
					if err := prev.CheckSignatureFrom(cur); err != nil {
						t.Errorf("certificate %d: %v", i-1, err)
					}
				}
				prev = cur
			}
			leaf := pair.Leaf
			if c.s.OnlyCN != (len(leaf.DNSNames) == 0) || c.s.NoCN != (leaf.Subject.CommonName == "") {
				t.Errorf("names %v, subject %q", leaf.DNSNames, leaf.Subject)
			}
			if c.s.CN != "" && leaf.Subject.CommonName != c.s.CN {
				t.Errorf("subject %q", leaf.Subject)
			}
			if c.s.NoKeyID != (len(leaf.SubjectKeyId) == 0) {
				t.Errorf("subject key identifier %x", leaf.SubjectKeyId)
			}
			if name == "expired" && time.Now().Before(leaf.NotAfter) {
				t.Error("not expired")
			}
			if b, _ := pem.Decode(key); c.s.OldKeyPEM == (b.Type == "PRIVATE KEY") {
				t.Errorf("key block %q", b.Type)
			}
		})
	}
}
