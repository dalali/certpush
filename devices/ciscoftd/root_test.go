package ciscoftd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// issue signs a certificate; without a parent it signs itself.
func issue(t *testing.T, name string, ca bool, parent *x509.Certificate, by *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		by = key
	}
	p := sign(t, name, ca, parent, key, by)
	c, err := x509.ParseCertificate(der(p))
	if err != nil {
		t.Fatal(err)
	}
	return c, key, p
}

func der(p string) []byte {
	b, _ := pem.Decode([]byte(p))
	return b.Bytes
}

// sign makes a certificate for key, signed by its parent's key.
func sign(t *testing.T, name string, ca bool, parent *x509.Certificate, key, by *ecdsa.PrivateKey) string {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	if ca {
		c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
	} else {
		c.DNSNames = []string{name}
	}
	if parent == nil {
		parent = c
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, by)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestTheRootGoesIntoTheTrustChain: FDM wants every issuer up to the root in
// the web UI's trust chain, and ACME CAs leave the root out. The fake refuses
// a chain that lacks one or has one too many.
func TestTheRootGoesIntoTheTrustChain(t *testing.T) {
	root, rootKey, rootPEM := issue(t, "test root", true, nil, nil)
	_, _, twinPEM := issue(t, "test root", true, nil, nil)          // the same name, another key
	renamed := sign(t, "renamed root", true, nil, rootKey, rootKey) // the same key, another name
	mid, midKey, midPEM := issue(t, "test intermediate", true, root, rootKey)
	_, key, leafPEM := issue(t, "ftd.example.com", false, mid, midKey)
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	trusted := x509.NewCertPool()
	trusted.AddCert(root)

	directPEM := sign(t, "ftd.example.com", false, root, key, rootKey)

	for _, tc := range []struct {
		name, leaf, chain, file string
		roots                   *x509.CertPool
		says                    string // of the refusal; "" when it is installed
	}{
		{name: "this machine trusts the CA", chain: midPEM, roots: trusted},
		{name: "root file", chain: midPEM, file: twinPEM + rootPEM, roots: x509.NewCertPool()},
		{name: "root file with the same key under another name first", chain: midPEM, file: renamed + rootPEM, roots: x509.NewCertPool()},
		{name: "only the same key under another name", chain: midPEM, file: renamed, roots: x509.NewCertPool(), says: "CERTPUSH_CISCOFTD_ROOT_FILE"},
		{name: "the CA sends its root", chain: midPEM + rootPEM, roots: x509.NewCertPool()},
		{name: "no root anywhere", chain: midPEM, roots: x509.NewCertPool(), says: "CERTPUSH_CISCOFTD_ROOT_FILE"},
		{name: "another CA's root file", chain: midPEM, file: twinPEM, roots: x509.NewCertPool(), says: "CERTPUSH_CISCOFTD_ROOT_FILE"},
		{name: "no chain, trusted CA", leaf: directPEM, roots: trusted},
		{name: "unreadable root file", chain: midPEM, file: "not a certificate", roots: trusted, says: "no readable PEM certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			devtest.Start(t, "ciscoftd", fakedev.Options{JobTime: time.Millisecond})
			cfg, err := ConfigFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			cfg.roots, cfg.pollEvery = tc.roots, time.Millisecond
			if tc.file != "" {
				cfg.RootFile = filepath.Join(t.TempDir(), "root.pem")
				if err := os.WriteFile(cfg.RootFile, []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if tc.leaf == "" {
				tc.leaf = leafPEM
			}
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(tc.leaf), ChainPEM: []byte(tc.chain), KeyPEM: keyPEM})
			if tc.says == "" && err != nil {
				t.Fatal(err)
			}
			if tc.says != "" && (err == nil || !strings.Contains(err.Error(), tc.says)) {
				t.Fatalf("want an error with %q, got %v", tc.says, err)
			}
		})
	}
}
