package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestCLIInstallPreflightsFullChain(t *testing.T) {
	leaf, issuer, key := testcert.Issued(false, "fixture.example.test")
	privateLeaf, privateIntermediate, privateRoot, privateKey := privateInstallChain(t)
	_, unrelated, _ := testcert.Issued(false, "other.example.test")
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("fixture")})
	truncated := append(bytes.Clone(issuer), []byte("-----BEGIN CERTIFICATE-----\n")...)
	for _, tc := range []struct {
		name         string
		cert, chain  []byte
		option, want string
	}{
		{"leaf only", leaf, nil, "", ""},
		{"separate", leaf, issuer, "file", ""},
		{"bundle", append(bytes.Clone(leaf), issuer...), nil, "", ""},
		{"root omitted", privateLeaf, privateIntermediate, "file", ""},
		{"intermediates out of order", privateLeaf, append(bytes.Clone(privateRoot), privateIntermediate...), "file", "certificate 1 is not issued by certificate 2"},
		{"empty flag", leaf, nil, "empty", "--chain requires a file path"},
		{"empty file", leaf, nil, "file", "--chain holds no certificate"},
		{"key only", leaf, key, "file", "--chain holds no certificate"},
		{"bad DER", leaf, bad, "file", "--chain certificate 1 is not valid X.509"},
		{"unrelated", leaf, unrelated, "file", "certificate 1 is not issued by certificate 2"},
		{"reversed", append(bytes.Clone(issuer), leaf...), nil, "", "doesn't belong"},
		{"truncated separate", leaf, truncated, "file", "--chain contains a malformed PEM"},
		{"truncated bundle", append(bytes.Clone(leaf), truncated...), nil, "", "--cert contains a malformed PEM"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			keyPEM := key
			if bytes.Equal(tc.cert, privateLeaf) {
				keyPEM = privateKey
			}
			writeFiles(t, dir, map[string][]byte{"cert.pem": tc.cert, "key.pem": keyPEM, "chain.pem": tc.chain})
			srv := sshxtest.Start(t)
			args := []string{"install", "--device", "ssh", "--cert", filepath.Join(dir, "cert.pem"), "--key", filepath.Join(dir, "key.pem"), "--verify=false"}
			switch tc.option {
			case "file":
				args = append(args, "--chain", filepath.Join(dir, "chain.pem"))
			case "empty":
				args = append(args, "--chain=")
			}
			code, output := runCLIChild(t, dir, args, sshInstallEnv(srv))
			if tc.want != "" {
				if code != 1 || !strings.Contains(output, tc.want) || len(srv.Execs()) != 0 {
					t.Fatalf("expected %q before any upload; got %d: %s", tc.want, code, output)
				}
			} else if code != 0 || len(srv.Execs()) == 0 {
				t.Fatalf("valid input did not reach install; got %d: %s", code, output)
			}
		})
	}
}

func privateInstallChain(t *testing.T) (leaf, intermediate, root, leafKey []byte) {
	t.Helper()
	now := time.Now()
	var issuer *x509.Certificate
	var signer *ecdsa.PrivateKey
	var blocks [][]byte
	for i, name := range []string{"fixture private root", "fixture intermediate", "fixture.example.test"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			BasicConstraintsValid: true, IsCA: i < 2,
			KeyUsage: x509.KeyUsageCertSign,
		}
		if i == 0 {
			issuer, signer = cert, key
		}
		if i == 2 {
			cert.KeyUsage = x509.KeyUsageDigitalSignature
			cert.DNSNames = []string{name}
			der, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			leafKey = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, issuer, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		blocks = append(blocks, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		issuer, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		signer = key
	}
	return blocks[2], blocks[1], blocks[0], leafKey
}
