//go:build e2e

package traefik

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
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
		traefikCIFail(t, "setup", "configuration", err)
	}
	d, err := New(cfg)
	if err != nil {
		traefikCIFail(t, "setup", "configuration", err)
	}
	const name = "traefik.example.test"
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var previous *x509.Certificate
	for _, rsaKey := range []bool{true, false} {
		stage := "ecdsa-install"
		if rsaKey {
			stage = "rsa-install"
		}
		leaf, chain, key := testcert.Issued(rsaKey, name)
		if err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}); err != nil {
			traefikCIFail(t, stage, "installation", err)
		}
		wantLeaf, leafErr := certpush.LeafFromPEM(leaf)
		wantChain, chainErr := certpush.LeafFromPEM(chain)
		if leafErr != nil || chainErr != nil || previous != nil && previous.Equal(wantLeaf) {
			traefikCIFail(t, stage, "certificate", nil)
		}
		for {
			now, err := certpush.ServedChain(ctx, d.Address(), name)
			if err == nil && len(now) == 2 && now[0].Equal(wantLeaf) && now[1].Equal(wantChain) {
				previous = now[0]
				break
			}
			select {
			case <-ctx.Done():
				traefikCIFail(t, "verification", "certificate", ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
}

// All callers pass fixed stage and category tokens; errors are never rendered.
func traefikCIFail(t *testing.T, stage, category string, err error) {
	t.Helper()
	switch {
	case errors.Is(err, context.Canceled):
		category = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		category = "deadline"
	case errors.Is(err, certpush.ErrOutcomeUnknown):
		category = "outcome-unknown"
	}
	fmt.Fprintln(os.Stderr, "CERTPUSH_CI_FAILURE:"+stage+":"+category)
	t.FailNow()
}
