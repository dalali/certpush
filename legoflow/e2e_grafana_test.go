//go:build e2e

package legoflow

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices"
	"github.com/dalali/certpush/internal/testcert"
	"github.com/go-acme/lego/v4/certcrypto"
)

// TestPebbleGrafana uses the already running Grafana HTTPS and OpenSSH
// fixture. It never provisions or talks to a non-loopback service.
func TestPebbleGrafana(t *testing.T) {
	if os.Getenv("CERTPUSH_GRAFANA_ACME_TEST") != "1" {
		t.Skip("set CERTPUSH_GRAFANA_ACME_TEST=1 in the Grafana loopback fixture")
	}
	for _, name := range []string{"CERTPUSH_SSH_HOST", "CERTPUSH_SSH_HTTPS_ADDR"} {
		if !isLoopbackFixtureAddress(os.Getenv(name)) {
			t.Fatalf("%s must be a numeric loopback address with a port", name)
		}
	}
	// A selected pilot missing its CA is a failure, not a skipped check.
	t.Setenv("CERTPUSH_E2E_REQUIRE", "1")
	p := startPebble(t)
	setTrust(t, p.roots)
	dev, err := devices.NewFromEnv("grafana")
	if err != nil {
		t.Fatal("could not configure Grafana fixture")
	}

	const domain = "grafana.example.test"
	check := issuedChainCheck(t, dev, domain)
	lifecycleChecking(t, p, dev, check, domain)

	o := pebbleOptions(t.TempDir(), domain)
	o.KeyType = certcrypto.EC256
	o.Force = true
	res, err := Run(t.Context(), dev, o)
	if err != nil || !res.Renewed {
		t.Fatalf("ECDSA rotation: renewed=%v: %v", res.Renewed, err)
	}
	leaf, err := certpush.LeafFromPEM(res.Certificate.CertPEM)
	if err != nil {
		t.Fatal("could not read the issued ECDSA leaf")
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatal("ECDSA rotation returned a different key type")
	}
	check("ECDSA rotation", res.Certificate)
}

func issuedChainCheck(t *testing.T, dev certpush.Device, domain string) func(string, certpush.Certificate) {
	t.Helper()
	return func(stage string, issued certpush.Certificate) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		got, err := certpush.ServedChain(ctx, dev.Address(), domain)
		if err != nil {
			t.Fatalf("%s: could not read the served certificate chain", stage)
		}
		if err := matchIssuedChain(got, issued.FullChain()); err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
	}
}

func matchIssuedChain(got []*x509.Certificate, remaining []byte) error {
	var want []*x509.Certificate
	for len(bytes.TrimSpace(remaining)) != 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return fmt.Errorf("invalid issued chain")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid issued certificate")
		}
		want = append(want, cert)
		remaining = rest
	}
	if len(want) < 2 {
		return fmt.Errorf("no intermediate in the issued chain")
	}
	if len(got) != len(want) {
		return fmt.Errorf("served %d certificates, want %d", len(got), len(want))
	}
	for i := range want {
		if !got[i].Equal(want[i]) {
			return fmt.Errorf("served certificate at position %d differed from the issued chain", i+1)
		}
	}
	return nil
}

func TestGrafanaPilotRequiresExactIssuedChain(t *testing.T) {
	const name = "grafana.example.test"
	leaf, intermediate, _ := testcert.Issued(false, name)
	otherLeaf, otherCA, _ := testcert.Issued(false, name)
	parse := func(material []byte) *x509.Certificate {
		t.Helper()
		cert, err := certpush.LeafFromPEM(material)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	issued := certpush.Certificate{CertPEM: leaf, ChainPEM: intermediate}
	leafCert, caCert := parse(leaf), parse(intermediate)
	if err := matchIssuedChain([]*x509.Certificate{leafCert, caCert}, issued.FullChain()); err != nil {
		t.Fatal(err)
	}
	for _, got := range [][]*x509.Certificate{
		{leafCert}, {leafCert, parse(otherCA)}, {parse(otherLeaf), caCert}, {caCert, leafCert},
	} {
		if err := matchIssuedChain(got, issued.FullChain()); err == nil {
			t.Fatal("accepted a different or incomplete served chain")
		}
	}
}

func isLoopbackFixtureAddress(address string) bool {
	endpoint, err := netip.ParseAddrPort(address)
	return err == nil && endpoint.Addr().IsLoopback() && endpoint.Port() != 0
}

func TestGrafanaPilotRejectsNonLoopbackFixtures(t *testing.T) {
	for _, address := range []string{"", "127.0.0.1", "localhost:2231", "127.0.0.1:0", "127.0.0.1:ssh", "192.0.2.10:2231", "[2001:db8::1]:2231"} {
		if isLoopbackFixtureAddress(address) {
			t.Errorf("accepted non-loopback fixture address %q", address)
		}
	}
	for _, address := range []string{"127.0.0.1:2231", "[::1]:8451"} {
		if !isLoopbackFixtureAddress(address) {
			t.Errorf("refused loopback fixture address %q", address)
		}
	}
}
