//go:build e2e

package legoflow

import (
	"crypto/ecdsa"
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
	opts := lifecycleChecking(t, p, dev, check, domain)
	opts.KeyType, opts.Force = certcrypto.EC256, true
	res, err := Run(t.Context(), dev, opts)
	if err != nil || !res.Renewed {
		t.Fatalf("ECDSA renewal: renewed=%v: %v", res.Renewed, err)
	}
	leaf, err := certpush.LeafFromPEM(res.Certificate.CertPEM)
	if err != nil {
		t.Fatal("could not read the issued ECDSA leaf")
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatal("ECDSA rotation used an unexpected key type")
	}
	check("ECDSA renewal", res.Certificate)
	rotated := res.Certificate
	opts.Force = false
	res, err = Run(t.Context(), dev, opts)
	if err != nil || res.Renewed {
		t.Fatalf("unchanged ECDSA run: renewed=%v: %v", res.Renewed, err)
	}
	check("unchanged ECDSA run", rotated)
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
