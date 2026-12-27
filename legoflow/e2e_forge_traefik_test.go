//go:build e2e

package legoflow

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices"
	"github.com/go-acme/lego/v4/certcrypto"
)

// Run after the existing Gitea or Forgejo HTTPS smoke check, in each
// fixture separately. Both serve the certificate and key supplied to
// their HTTPS listener; the fixture supplies its own reload action.
// https://docs.gitea.com/administration/https-setup/
// https://forgejo.org/docs/latest/admin/config-cheat-sheet/#server-server
func TestPebbleGitForge(t *testing.T) {
	if os.Getenv("CERTPUSH_FORGE_ACME_TEST") != "1" {
		t.Skip("set CERTPUSH_FORGE_ACME_TEST=1 in the existing forge fixture")
	}
	kind := os.Getenv("CERTPUSH_FORGE_TEST")
	if kind != "gitea" && kind != "forgejo" {
		t.Fatal("forge fixture must select gitea or forgejo")
	}
	if !isLoopbackFixtureAddress(os.Getenv("CERTPUSH_SSH_HOST")) ||
		!isLoopbackFixtureAddress(os.Getenv("CERTPUSH_SSH_HTTPS_ADDR")) {
		t.Fatal("forge SSH and HTTPS fixture addresses must be numeric loopback addresses with ports")
	}
	runExistingLoopbackACMELifecycle(t, kind, "forge.example.test")
}

// Run after the existing Traefik smoke check. The file provider observes
// an update under its fixture directory without restarting Traefik.
// https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-certificates/
func TestPebbleTraefik(t *testing.T) {
	if os.Getenv("CERTPUSH_TRAEFIK_ACME_TEST") != "1" {
		t.Skip("set CERTPUSH_TRAEFIK_ACME_TEST=1 in the existing Traefik fixture")
	}
	if !isSplitLoopbackFixtureAddress(os.Getenv("CERTPUSH_TRAEFIK_HOST"), os.Getenv("CERTPUSH_TRAEFIK_PORT")) ||
		!isLoopbackFixtureAddress(os.Getenv("CERTPUSH_TRAEFIK_VERIFY_ADDR")) {
		t.Fatal("Traefik SSH and HTTPS fixture addresses must be numeric loopback addresses with ports")
	}
	runExistingLoopbackACMELifecycle(t, "traefik", "traefik.example.test")
}

func isSplitLoopbackFixtureAddress(host, port string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Zone() == "" && isLoopbackFixtureAddress(net.JoinHostPort(host, port))
}

func runExistingLoopbackACMELifecycle(t *testing.T, provider, domain string) {
	t.Helper()
	dev, err := devices.NewFromEnv(provider)
	if err != nil || !isLoopbackFixtureAddress(dev.Address()) {
		t.Fatal("could not configure the loopback HTTPS fixture")
	}

	// Selecting a pilot without the local test CA is a failure. The
	// shared Pebble setup never points at a public ACME directory.
	t.Setenv("CERTPUSH_E2E_REQUIRE", "1")
	p := startPebble(t)
	setTrust(t, p.roots)

	check := issuedChainCheck(t, dev, domain)
	opts := lifecycleChecking(t, p, dev, func(stage string, issued certpush.Certificate) {
		t.Helper()
		checkLifecycleKeyType(t, stage, issued, x509.RSA)
		check(stage, issued)
	}, domain)
	for _, rotation := range []struct {
		label string
		key   certcrypto.KeyType
		want  x509.PublicKeyAlgorithm
	}{
		{"RSA to ECDSA", certcrypto.EC256, x509.ECDSA},
		{"ECDSA to RSA", certcrypto.RSA2048, x509.RSA},
	} {
		opts.KeyType, opts.Force = rotation.key, true
		res, err := Run(t.Context(), dev, opts)
		if err != nil || !res.Renewed {
			t.Fatalf("%s renewal: renewed=%v: %v", rotation.label, res.Renewed, err)
		}
		rotated := res.Certificate
		checkLifecycleKeyType(t, rotation.label, rotated, rotation.want)
		check(rotation.label, rotated)

		opts.Force = false
		res, err = Run(t.Context(), dev, opts)
		if err != nil || res.Renewed {
			t.Fatalf("%s unchanged run: renewed=%v: %v", rotation.label, res.Renewed, err)
		}
		check(rotation.label+" unchanged run", rotated)
	}
}

func checkLifecycleKeyType(t *testing.T, stage string, issued certpush.Certificate, want x509.PublicKeyAlgorithm) {
	t.Helper()
	leaf, err := certpush.LeafFromPEM(issued.CertPEM)
	if err != nil {
		t.Fatalf("%s: could not read the issued leaf", stage)
	}
	switch key := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if want == x509.RSA && key.N.BitLen() == 2048 {
			return
		}
	case *ecdsa.PublicKey:
		if want == x509.ECDSA && key.Curve.Params().BitSize == 256 {
			return
		}
	}
	t.Fatalf("%s: issued leaf does not use the requested %v key", stage, want)
}

func TestSplitFixtureRequiresExplicitNumericLoopback(t *testing.T) {
	for _, tc := range []struct {
		host, port string
		ok         bool
	}{
		{"127.0.0.1", "2229", true},
		{"::1", "2229", true},
		{"localhost", "2229", false},
		{"192.0.2.10", "2229", false},
		{"::1%fixture", "2229", false},
		{"127.0.0.1", "0", false},
		{"127.0.0.1", "", false},
		{"127.0.0.1", "65536", false},
		{"127.0.0.1:2229", "22", false},
	} {
		if got := isSplitLoopbackFixtureAddress(tc.host, tc.port); got != tc.ok {
			t.Errorf("address %q port %q: got %t, want %t", tc.host, tc.port, got, tc.ok)
		}
	}
}
