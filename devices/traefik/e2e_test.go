//go:build e2e

package traefik

import (
	"context"
	"crypto/x509"
	"os"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestTraefikFileProviderReal(t *testing.T) {
	if os.Getenv("CERTPUSH_TRAEFIK_REAL_TEST") == "" {
		t.Skip("requires the dedicated local Traefik fixture")
	}
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal("invalid test configuration")
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal("could not initialise provider")
	}
	const name = "traefik.example.test"
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var previous *x509.Certificate
	for _, rsaKey := range []bool{true, false} {
		leaf, chain, key := testcert.Issued(rsaKey, name)
		if err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}); err != nil {
			t.Fatal("provider did not install the test certificate")
		}
		wantLeaf, leafErr := certpush.LeafFromPEM(leaf)
		wantChain, chainErr := certpush.LeafFromPEM(chain)
		if leafErr != nil || chainErr != nil || previous != nil && previous.Equal(wantLeaf) {
			t.Fatal("test did not generate a new leaf and intermediate")
		}
		for {
			now, err := certpush.ServedChain(ctx, d.Address(), name)
			if err == nil && len(now) == 2 && now[0].Equal(wantLeaf) && now[1].Equal(wantChain) {
				previous = now[0]
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("Traefik did not serve the exact leaf and intermediate")
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
}
