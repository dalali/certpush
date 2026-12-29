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
		ciFail(t, "setup", "configuration", nil)
	}
	c, err := PresetConfigFromEnv(kind)
	if err != nil {
		ciFail(t, "setup", "configuration", err)
	}
	d, err := New(c)
	if err != nil {
		ciFail(t, "setup", "configuration", err)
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
			ciFail(t, "readiness", "certificate", ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
	for _, rsa := range []bool{true, false} {
		stage := "ecdsa-install"
		if rsa {
			stage = "rsa-install"
		}
		leaf, chain, key := testcert.Issued(rsa, name)
		if err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}); err != nil {
			ciFail(t, stage, "installation", err)
		}
		a, ea := certpush.LeafFromPEM(leaf)
		b, eb := certpush.LeafFromPEM(chain)
		if ea != nil || eb != nil {
			ciFail(t, stage, "certificate", nil)
		}
		for {
			served, err := certpush.ServedChain(ctx, d.Address(), name)
			if err == nil && len(served) == 2 && served[0].Equal(a) && served[1].Equal(b) {
				break
			}
			select {
			case <-ctx.Done():
				ciFail(t, "verification", "certificate", ctx.Err())
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
}
