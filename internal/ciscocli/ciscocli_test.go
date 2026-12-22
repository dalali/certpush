package ciscocli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/pkcs12"

	"github.com/dalali/certpush"
)

// chain returns a leaf signed by an intermediate, as PEM, and the leaf key.
func chain(t *testing.T, rsaKey bool) (certPEM, interPEM, keyPEM []byte) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Test Intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	var pub, priv any
	if rsaKey {
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		pub, priv = &k.PublicKey, k
	} else {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pub, priv = &k.PublicKey, k
	}
	leaf := &x509.Certificate{SerialNumber: new(big.Int).SetBytes([]byte{0x04, 0x12, 0x34, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45}),
		Subject: pkix.Name{CommonName: "fw.example.com"}, DNSNames: []string{"fw.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Date(2027, 5, 11, 12, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(priv)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
}

func TestPKCS12RoundTrip(t *testing.T) {
	for _, rsaKey := range []bool{true, false} {
		leaf, inter, key := chain(t, rsaKey)
		b, err := Prepare(certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key})
		if err != nil {
			t.Fatal(err)
		}
		der, err := b.PKCS12("Secr3tPass")
		if err != nil {
			t.Fatal(err)
		}
		// golang.org/x/crypto/pkcs12 checks the MAC and decrypts both bags.
		blocks, err := pkcs12.ToPEM(der, "Secr3tPass")
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		var certs, keys int
		for _, blk := range blocks {
			switch blk.Type {
			case "CERTIFICATE":
				certs++
			case "PRIVATE KEY":
				keys++
			}
		}
		if certs != 2 || keys != 1 {
			t.Fatalf("got %d certificates and %d keys", certs, keys)
		}
		if _, err := pkcs12.ToPEM(der, "wrong"); err == nil {
			t.Fatal("wrong password accepted")
		}
		// OpenSSL, when present, must read it with its default (non-legacy) provider.
		if path, err := exec.LookPath("openssl"); err == nil {
			f := filepath.Join(t.TempDir(), "c.p12")
			if err := os.WriteFile(f, der, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(path, "pkcs12", "-in", f, "-info", "-nodes", "-passin", "pass:Secr3tPass").CombinedOutput()
			if err != nil {
				t.Fatalf("openssl: %v\n%s", err, out)
			}
			for _, want := range []string{"MAC: sha1", "pbeWithSHA1And3-KeyTripleDES-CBC", "BEGIN CERTIFICATE", "PRIVATE KEY"} {
				if !bytes.Contains(out, []byte(want)) {
					t.Fatalf("openssl output lacks %q:\n%s", want, out)
				}
			}
		}
	}
}

func TestPrepareErrors(t *testing.T) {
	leaf, inter, _ := chain(t, false)
	_, _, other := chain(t, false)
	if _, err := Prepare(certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: other}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched key: %v", err)
	}
	if _, err := Prepare(certpush.Certificate{CertPEM: leaf}); err == nil {
		t.Fatal("missing key accepted")
	}
}

func TestTrustpointName(t *testing.T) {
	leaf, _, key := chain(t, false)
	b, err := Prepare(certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err != nil {
		t.Fatal(err)
	}
	if got := TrustpointName("certpush", b.Leaf); got != "certpush-20270511-EF012345" {
		t.Fatalf("name %q", got)
	}
}

func TestReferenced(t *testing.T) {
	cfg := `crypto ca trustpoint certpush-A
 keypair certpush-A
crypto ca trustpoint certpush-B
 keypair certpush-A
crypto ca certificate chain certpush-A
 certificate 0412
    308203c5 30820
  quit
ssl trust-point certpush-B outside
`
	own := []string{"crypto ca trustpoint", "crypto ca certificate chain"}
	if Referenced(cfg, "certpush-A", own, "keypair") {
		t.Fatal("certpush-A is only named as a key pair outside its own blocks")
	}
	if !Referenced(cfg, "certpush-A", own) {
		t.Fatal("certpush-A key pair is in use by certpush-B")
	}
	if !Referenced(cfg, "certpush-B", own, "keypair") {
		t.Fatal("certpush-B is bound to ssl")
	}
	if got := Names(cfg, "crypto ca trustpoint"); strings.Join(got, ",") != "certpush-A,certpush-B" {
		t.Fatalf("names %v", got)
	}
}

func TestTail(t *testing.T) {
	long := strings.Repeat("x", 600) + "abc#"
	if promptRE.MatchString(tail(long)) {
		t.Fatal("a long line cut in the middle matched as a prompt")
	}
	cfg := strings.Repeat("interface Gi1/0/1\n description x\n", 20000) + "end\r\nsw1# "
	if !promptRE.MatchString(tail(cfg)) {
		t.Fatal("prompt after a long output not found")
	}
}
