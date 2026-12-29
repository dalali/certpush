package legoflow

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
)

func TestRunStabilizesReconciliationBeforeRecording(t *testing.T) {
	for _, tc := range []struct {
		name string
		// The first handshake (discovery) always matches pending.
		follow         []bool
		stop           bool
		limit          bool
		budget         time.Duration
		parentDeadline bool
		want           error
	}{
		{name: "mixed old and new handshakes", follow: []bool{true, false, true, false}, want: ErrNotServed},
		{name: "eventually stable", follow: []bool{false, true, true, true}},
		{name: "parent canceled while settling", follow: []bool{true}, stop: true, want: context.Canceled},
		{name: "parent deadline expired before settle", follow: []bool{true}, parentDeadline: true, want: context.DeadlineExceeded},
		{name: "configured below settling window", budget: time.Second, want: errReconciliationBudget},
		{name: "configured exactly settling window", budget: certpush.VerificationSettleWindow, want: errReconciliationBudget},
		{name: "verification window expired before settle", follow: []bool{true}, limit: true, want: ErrNotServed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
				var pendingPEM []byte
				h := newHarness(t, func() []byte { return pendingPEM })
				o := h.opts()
				o.VerifyTimeout = certpush.VerificationSettleWindow + time.Second
				if tc.budget != 0 {
					o.VerifyTimeout = tc.budget
				}
				st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
				old, oldPEM := h.ca.issue(t, h.now.Add(-2*time.Hour), 90*24*time.Hour, o.Domains...)
				latest, pendingPEM := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
				for _, saveErr := range []error{st.saveInstalled(oldPEM), st.saveIssued(pendingPEM), st.savePendingVerification(pendingPEM)} {
					if saveErr != nil {
						t.Fatal(saveErr)
					}
				}
				if err := st.recordFailure(h.now, errors.New("fixture retry")); err != nil {
					t.Fatal(err)
				}
				h.now = st.loadFailures().NextTry
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.parentDeadline {
					var cancelDeadline context.CancelFunc
					ctx, cancelDeadline = context.WithTimeout(ctx, o.VerifyTimeout/2)
					defer cancelDeadline()
				}
				calls := 0
				verify = func(ctx context.Context, addr, name string, candidate []byte) error {
					calls++
					if addr != dev.Address() || name != o.Domains[0] {
						t.Fatal("reconciliation checked an unexpected target")
					}
					if got, err := certpush.LeafFromPEM(candidate); err != nil || !got.Equal(latest) {
						t.Fatal("reconciliation did not pin the candidate")
					}
					streak := 0
					for _, match := range tc.follow {
						leaf := old
						if match {
							leaf = latest
						}
						if leaf.Equal(latest) {
							streak++
						} else {
							streak = 0
						}
					}
					if tc.stop {
						cancel()
						return nil // even an apparent success cannot hide cancellation
					}
					if tc.parentDeadline {
						<-ctx.Done()
						return nil // Verify can accept a partial streak at a parent deadline
					}
					if tc.limit {
						<-ctx.Done()
						if ctx.Err() != context.Canceled {
							t.Fatal("settling timeout was exposed as a partial-success deadline")
						}
						return nil // simulate a result arriving just after expiration
					}
					if streak < 3 {
						return errors.New("synthetic unstable check")
					}
					return nil
				}
				r, err := Run(ctx, dev, o)
				wantCalls := 1
				if tc.budget != 0 {
					wantCalls = 0
				}
				if calls != wantCalls || !errors.Is(err, tc.want) || r.Renewed || len(h.acme.orders) != 0 || dev.installs != 0 {
					t.Fatalf("settling calls %d, orders %d, installs %d, result %v, error %v; want %v",
						calls, len(h.acme.orders), dev.installs, r.Reason, err, tc.want)
				}
				check := func(got, want *x509.Certificate) {
					t.Helper()
					if got == nil || !got.Equal(want) {
						t.Fatal("unexpected persisted leaf")
					}
				}
				check(st.loadIssued(), latest)
				path := st.path("pending-verification", ".pem")
				if tc.want != nil {
					check(st.loadInstalled(), old)
					check(readLeaf(path), latest)
					if st.loadFailures() == nil {
						t.Fatal("unsettled check cleared retry state")
					}
				} else {
					check(st.loadInstalled(), latest)
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) || st.loadFailures() != nil {
						t.Fatal("stable exact leaf did not clear reconciled state")
					}
				}
			})
		})
	}
}

func TestRunShortVerificationBudgetStillAllowsNormalInstall(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	o.VerifyTimeout = time.Second
	if r, err := Run(t.Context(), dev, o); err != nil || !r.Renewed || dev.installs != 1 || len(h.acme.orders) != 1 {
		t.Fatalf("normal install with a short budget changed: renewed = %t, err = %v", r.Renewed, err)
	}
}

func TestConfirmReconciledLeafCanceledBeforeBudgetCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := confirmReconciledLeaf(ctx, nil, Options{VerifyTimeout: time.Second}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation before budget check, got %v", err)
	}
}
