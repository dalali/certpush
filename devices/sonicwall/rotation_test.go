package sonicwall

import (
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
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
			clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
			cfg.now = func() time.Time { clock = clock.Add(time.Second); return clock }
			cfg.settle = 10 * time.Second
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			first, ec, rsa := devtest.Issue(true), devtest.Issue(false), devtest.Issue(true)
			if err := d.Install(t.Context(), first); err != nil {
				t.Fatal(err)
			}
			devtest.Serves(t, d, first)
			if err := e.SetFaults("commit-cut"); err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), ec); err != nil {
				t.Fatalf("a lost reply after the change should be reconciled: %v", err)
			}
			devtest.Serves(t, d, ec)
			if err := e.SetFaults("commit-lost"); err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), rsa); err == nil {
				t.Fatal("reported success although the key-type change did not take effect")
			}
			devtest.Serves(t, d, ec)
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), rsa); err != nil {
				t.Fatalf("the next run could not finish the change back to RSA: %v", err)
			}
			devtest.Serves(t, d, rsa)
			e.Close()
			if n := strings.Count(trace.String(), "POST /api/sonicos/config/pending"); n != 4 {
				t.Fatalf("sent %d commit requests for four attempts", n)
			}
		})
	}
}
