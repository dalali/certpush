//go:build e2e

package sshdev

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestForgeSSHPresetReal(t *testing.T) {
	kind := os.Getenv("CERTPUSH_FORGE_TEST")
	if kind == "" {
		t.Skip("requires the local forge fixture")
	}
	if kind != "gitea" && kind != "forgejo" {
		t.Fatal("unexpected fixture type")
	}
	c, err := PresetConfigFromEnv(kind)
	if err != nil {
		t.Fatal("could not build SSH fixture configuration")
	}
	d, err := New(c)
	if err != nil {
		t.Fatal("could not initialise the SSH preset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	const name = "forge.example.test"
	for {
		if _, err := certpush.Served(ctx, d.Address(), name); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("initial HTTPS fixture did not start")
		case <-time.After(250 * time.Millisecond):
		}
	}
	for _, rsa := range []bool{true, false} {
		leaf, chain, key := testcert.Issued(rsa, name)
		if err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}); err != nil {
			t.Fatal("could not install the synthetic certificate through SSH")
		}
		a, ea := certpush.LeafFromPEM(leaf)
		b, eb := certpush.LeafFromPEM(chain)
		if ea != nil || eb != nil {
			t.Fatal("failed to generate fixture certificates")
		}
		for {
			served, err := certpush.ServedChain(ctx, d.Address(), name)
			if err == nil && len(served) == 2 && served[0].Equal(a) && served[1].Equal(b) {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("forge did not serve the expected leaf and intermediate")
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
}
