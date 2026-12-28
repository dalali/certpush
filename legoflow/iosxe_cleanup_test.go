package legoflow

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/ciscoiosxe"
	"github.com/dalali/certpush/internal/ciscocli"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// The fake ACME client and the synthetic CLI/HTTPS fixture exercise Run,
// not just the provider directly. A disabled outer verification must not
// disable the provider's independent gate on retiring rollback material.
func TestIOSXERenewalWithoutVerifyRetainsRollback(t *testing.T) {
	var log strings.Builder
	e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Log: &log})
	cfg, err := ciscoiosxe.ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Timeout = 10 * time.Second
	d, err := ciscoiosxe.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func() []byte { return nil })
	opts := h.opts()
	opts.Domains = []string{devtest.Domain}
	opts.Verify, opts.Force = false, true
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	first, err := Run(ctx, d, opts)
	if err != nil || !first.Renewed {
		t.Fatalf("first install: renewed=%v, err=%v", first.Renewed, err)
	}
	devtest.Serves(t, d, first.Certificate)
	oldLeaf, err := certpush.LeafFromPEM(first.Certificate.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	old := ciscocli.TrustpointName("certpush", oldLeaf)
	if err := e.SetFaults("stale-https"); err != nil {
		t.Fatal(err)
	}
	second, err := Run(ctx, d, opts)
	if err != nil || !second.Renewed || len(h.acme.orders) != 2 {
		t.Fatalf("second install without outer verification: renewed=%v, err=%v", second.Renewed, err)
	}
	newLeaf, err := certpush.LeafFromPEM(second.Certificate.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	got, err := certpush.Served(ctx, d.Address(), devtest.Domain)
	if err != nil || !got.Equal(oldLeaf) || got.Equal(newLeaf) {
		t.Fatal("fixture did not keep serving the previous leaf")
	}
	e.Close()
	out := log.String()
	if !strings.Contains(out, "ip http secure-trustpoint "+ciscocli.TrustpointName("certpush", newLeaf)) ||
		strings.Contains(out, "no crypto pki trustpoint "+old) ||
		strings.Contains(out, "crypto key zeroize ec "+old) ||
		strings.Contains(out, "crypto key zeroize rsa "+old) {
		t.Fatal("new binding not attempted or rollback material retired before verification")
	}
}
