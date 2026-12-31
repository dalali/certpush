package sonicwall

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// SonicOS stages changes until a commit, independent of the configured
// certificate import form. The two fake variants model their own upload
// formats and the same documented transaction boundary.
// https://www.sonicwall.com/support/knowledge-base/kA1VN0000000FGr0AM
func TestKeyTypeChangesWithLostCommitReply(t *testing.T) {
	for _, variant := range []string{"7.0", "7.3"} {
		t.Run(variant, func(t *testing.T) {
			var trace strings.Builder
			e := devtest.Start(t, "sonicwall", fakedev.Options{Variant: variant, Log: &trace})
			cfg, err := ConfigFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			cfg.settle = 10 * time.Second
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			issue := func(rsa bool) certpush.Certificate {
				leaf, chain, key := testcert.Issued(rsa, devtest.Domain)
				return certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
			}
			first, ec, rsa := issue(true), issue(false), issue(true)
			assertChain := func(c certpush.Certificate) {
				t.Helper()
				if n := devtest.Serves(t, d, c); n != 2 {
					t.Fatalf("served %d certificates, want leaf and intermediate", n)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				got, err := certpush.ServedChain(ctx, d.Address(), devtest.Domain)
				want, parseErr := certpush.LeafFromPEM(c.ChainPEM)
				if err != nil || parseErr != nil || len(got) != 2 || !got[1].Equal(want) {
					t.Fatal("rotation did not serve the exact intermediate for its current leaf")
				}
			}
			if err := d.Install(t.Context(), first); err != nil {
				t.Fatal(err)
			}
			assertChain(first)
			if err := e.SetFaults("commit-cut"); err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), ec); err != nil {
				t.Fatalf("a lost reply after the change should be reconciled: %v", err)
			}
			assertChain(ec)
			if err := e.SetFaults("commit-lost"); err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), rsa); err == nil {
				t.Fatal("reported success although the key-type change did not take effect")
			}
			assertChain(ec)
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			// The lost run left its certificate behind. SonicOS doesn't show
			// what it holds, so it isn't chosen; a new one goes in.
			if err := d.Install(t.Context(), rsa); err == nil || !strings.Contains(err.Error(), "if an interrupted run left it there") {
				t.Fatalf("chose a certificate nobody can check: %v", err)
			}
			assertChain(ec)
			rsa = issue(true)
			if err := d.Install(t.Context(), rsa); err != nil {
				t.Fatalf("a new certificate could not finish the change back to RSA: %v", err)
			}
			assertChain(rsa)
			e.Close()
			if n := strings.Count(trace.String(), "POST /api/sonicos/config/pending"); n != 4 {
				t.Fatalf("sent %d commit requests for four imports", n)
			}
		})
	}
}
