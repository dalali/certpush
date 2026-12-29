package legoflow

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

func TestRunUnverifiedReplacementDoesNotBecomeOfflineSuccess(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
	offline := false
	h := newHarness(t, func() []byte {
		if offline {
			return nil
		}
		return dev.served
	})
	o := h.opts()
	s := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	if _, err := Run(t.Context(), dev, o); err != nil {
		t.Fatal(err)
	}
	old := s.loadInstalled()
	if old == nil {
		t.Fatal("missing confirmed leaf")
	}
	dev.ignore = true
	o.Force = true
	if r, err := Run(t.Context(), dev, o); err == nil || !r.Renewed {
		t.Fatalf("expected accepted upload and failed verification: %+v %v", r, err)
	}
	issued := s.loadIssued()
	if issued == nil || issued.Equal(old) || !s.loadInstalled().Equal(old) {
		t.Fatal("unverified leaf replaced the confirmed record")
	}
	pem, err := os.ReadFile(s.path("issued", ".pem"))
	if err != nil {
		t.Fatal(err)
	}
	o.Force = false
	offline = true
	if _, err := Run(t.Context(), dev, o); !errors.Is(err, ErrBackoff) {
		t.Fatalf("pending attempt bypassed existing backoff: %v", err)
	}
	h.now = s.loadFailures().NextTry
	if r, err := Run(t.Context(), dev, o); !errors.Is(err, ErrNotServed) || r.Renewed || len(h.acme.orders) != 2 || dev.installs != 2 {
		t.Fatalf("offline run claimed success or reordered: %+v %v", r, err)
	}
	offline = false
	dev.served = pem
	if r, err := Run(t.Context(), dev, o); err != nil || r.Renewed || len(h.acme.orders) != 2 {
		t.Fatalf("observed leaf did not reconcile: %+v %v", r, err)
	}
	if got := s.loadInstalled(); got == nil || !got.Equal(issued) || s.loadFailures() != nil {
		t.Fatal("observed exact leaf was not confirmed")
	}
}

type stopsAfterAccept struct {
	fakeUploader
	stop func()
}

func (d *stopsAfterAccept) Install(ctx context.Context, c certpush.Certificate) error {
	if err := d.fakeUploader.Install(ctx, c); err != nil {
		return err
	}
	d.stop()
	return nil
}

func TestRunCancellationAfterAcceptedUploadLeavesPendingLeaf(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := &stopsAfterAccept{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}, ignore: true}, stop: cancel}
	h := newHarness(t, func() []byte { return nil })
	o := h.opts()
	if _, err := Run(ctx, d, o); err == nil {
		t.Fatal("canceled installation was reported as verified")
	}
	s := newState(o.StateDir, d, o.Domains, o.CADirURL)
	pending := readLeaf(s.path("pending-verification", ".pem"))
	if pending == nil || !pending.Equal(s.loadIssued()) || s.loadInstalled() != nil {
		t.Fatal("cancellation lost or promoted the pending certificate")
	}
}

func TestRunObservedExpiryOfLastInstalledLeafDoesNotRepeatRecovery(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}, ignore: true}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	s := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	_, dev.served = h.ca.issue(t, h.now.Add(-25*time.Hour), 24*time.Hour, o.Domains...)
	if err := s.saveInstalled(dev.served); err != nil {
		t.Fatal(err)
	}
	_, replacement := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	if err := s.saveIssued(replacement); err != nil {
		t.Fatal(err)
	}
	if r, err := Run(t.Context(), dev, o); err == nil || !r.Renewed || len(h.acme.orders) != 1 {
		t.Fatalf("expected one accepted but unverified recovery: %+v %v", r, err)
	}
	h.now = s.loadFailures().NextTry
	if r, err := Run(t.Context(), dev, o); !errors.Is(err, ErrNotServed) || r.Renewed || len(h.acme.orders) != 1 {
		t.Fatalf("expired stored leaf bypassed its recovery claim: %+v %v", r, err)
	}
}

func TestRunInvalidDomainsStopBeforeStateOrOrder(t *testing.T) {
	d := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
	h := newHarness(t, func() []byte { return d.served })
	for _, domain := range []string{"", "  ", ".", "*.", "*", "example..test", ".example.test", "example.test..", "*.example..test", "a\u3002\u3002test"} {
		o := h.opts()
		o.StateDir = filepath.Join(h.dir, "not-created")
		o.Domains = append(o.Domains, domain)
		if _, err := Run(t.Context(), d, o); err == nil {
			t.Fatalf("accepted domain %q", domain)
		}
		if _, err := os.Stat(o.StateDir); !errors.Is(err, os.ErrNotExist) || len(h.acme.orders) != 0 || d.installs != 0 {
			t.Fatalf("invalid domain reached state or device: %q", domain)
		}
	}
	for in, want := range map[string]string{"*.BÜCHER.example.": "*.xn--bcher-kva.example", "private_label.example.": "private_label.example", "example.test.": "example.test"} {
		if got, err := asciiName(in); err != nil || got != want {
			t.Errorf("normalization of %q: %q, %v", in, got, err)
		}
	}
}

func TestRunVerifyFalseStillRecordsAcceptedReplacement(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
	h := newHarness(t, func() []byte { return nil })
	o := h.opts()
	s := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	dev.ignore = true
	if _, err := Run(t.Context(), dev, o); err == nil {
		t.Fatal("expected first verification to fail")
	}
	oldPending := readLeaf(s.path("pending-verification", ".pem"))
	if oldPending == nil {
		t.Fatal("missing first pending leaf")
	}
	o.Force = true
	o.Verify = false
	if r, err := Run(t.Context(), dev, o); err != nil || !r.Renewed {
		t.Fatalf("explicit no-verify install failed: %+v %v", r, err)
	}
	installed, issued := s.loadInstalled(), s.loadIssued()
	if installed == nil || issued == nil || !installed.Equal(issued) || installed.Equal(oldPending) {
		t.Fatal("explicit no-verify did not record the accepted replacement")
	}
	if readLeaf(s.path("pending-verification", ".pem")) != nil || s.loadFailures() != nil {
		t.Fatal("successful install left stale verification or failure records")
	}
	o.Force = false
	if r, err := Run(t.Context(), dev, o); err != nil || r.Renewed || len(h.acme.orders) != 2 {
		t.Fatalf("offline, intentional no-verify certificate didn't retain normal fallback: %+v %v", r, err)
	}
}

func TestRunExpiredPendingLeafCanBeReconciledAndRenewed(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	s := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	_, dev.served = h.ca.issue(t, h.now.Add(-25*time.Hour), 24*time.Hour, o.Domains...)
	if err := s.saveIssued(dev.served); err != nil {
		t.Fatal(err)
	}
	if err := s.savePendingVerification(dev.served); err != nil {
		t.Fatal(err)
	}
	if r, err := Run(t.Context(), dev, o); err != nil || !r.Renewed || len(h.acme.orders) != 1 {
		t.Fatalf("exact expired pending leaf blocked a due renewal: %+v %v", r, err)
	}
	if readLeaf(s.path("pending-verification", ".pem")) != nil || s.loadInstalled() == nil {
		t.Fatal("successful rotation did not finish reconciliation")
	}
}

func TestRunConfirmedReplacementDoesNotInheritDifferentLeafFailure(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}, installErr: errors.New("fixture refused install")}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	s := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	if _, err := Run(t.Context(), dev, o); err == nil {
		t.Fatal("expected initial definite failure")
	}
	first := s.loadIssued()
	f := s.loadFailures()
	if f == nil || !failedInstallFor(f, first) {
		t.Fatal("initial refusal was not bound to issued leaf")
	}
	o.Force = true
	dev.ignore = true
	dev.installErr = nil
	if _, err := Run(t.Context(), dev, o); err == nil {
		t.Fatal("expected unverified replacement")
	}
	next := s.loadIssued()
	if next.Equal(first) || failedInstallFor(s.loadFailures(), next) {
		t.Fatal("different leaf inherited definite install failure")
	}
	leafPEM, err := os.ReadFile(s.path("issued", ".pem"))
	if err != nil {
		t.Fatal(err)
	}
	dev.served = leafPEM
	o.Force = false
	h.now = s.loadFailures().NextTry
	if r, err := Run(t.Context(), dev, o); err != nil || r.Renewed || len(h.acme.orders) != 2 {
		t.Fatalf("different accepted leaf did not reconcile: %+v %v", r, err)
	}
}

func TestRunLegacyRefusalDoesNotInheritIntoAcceptedReplacement(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}, ignore: true}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	s := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	previous, previousPEM := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	if err := s.saveIssued(previousPEM); err != nil {
		t.Fatal(err)
	}
	// This is an older failure record, before the install_leaf field existed.
	legacy := []byte(`{"count":1,"last":"2022-01-01T00:00:00Z","next_try":"2022-01-01T00:01:00Z","last_error":"the device: refused","summary":1,"install_failed":true,"install_error":"the device: refused"}`)
	if err := writeFile(s.path("failures", ".json"), legacy); err != nil {
		t.Fatal(err)
	}
	if f := s.loadFailures(); f == nil || !failedInstallFor(f, previous) || f.InstallLeaf != "" {
		t.Fatal("invalid legacy refusal fixture")
	}
	o.Force = true
	if r, err := Run(t.Context(), dev, o); err == nil || !r.Renewed {
		t.Fatalf("expected accepted, initially unverified install: %+v %v", r, err)
	}
	newest := s.loadIssued()
	f := s.loadFailures()
	if newest == nil || newest.Equal(previous) || f == nil || !failedInstallFor(f, previous) || failedInstallFor(f, newest) {
		t.Fatal("legacy refusal did not stay with the previous leaf")
	}
	latestPEM, err := os.ReadFile(s.path("issued", ".pem"))
	if err != nil {
		t.Fatal(err)
	}
	dev.served = latestPEM
	h.now = f.NextTry
	o.Force = false
	if r, err := Run(t.Context(), dev, o); err != nil || r.Renewed || len(h.acme.orders) != 1 {
		t.Fatalf("new exact leaf could not reconcile: %+v %v", r, err)
	}
	if confirmed := s.loadInstalled(); confirmed == nil || !confirmed.Equal(newest) {
		t.Fatal("new leaf was not recorded as installed")
	}
}

func TestRunCancellationOnSuccessfulOrderPreservesEarlierRefusal(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
	offline := false
	h := newHarness(t, func() []byte {
		if offline {
			return nil
		}
		return dev.served
	})
	o := h.opts()
	s := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	if _, err := Run(t.Context(), dev, o); err != nil {
		t.Fatal(err)
	}
	lastConfirmed := s.loadInstalled()
	if lastConfirmed == nil {
		t.Fatal("initial install was not saved")
	}
	o.Force = true
	dev.installErr = errors.New("fixture refused new install")
	if _, err := Run(t.Context(), dev, o); err == nil {
		t.Fatal("expected definite prior refusal")
	}
	firstRefused := s.loadIssued()
	if firstRefused == nil || !failedInstallFor(s.loadFailures(), firstRefused) {
		t.Fatal("test did not seed a previous definite refusal")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h.acme.beforeOrder = cancel
	if r, err := Run(ctx, dev, o); !errors.Is(err, context.Canceled) || r.Renewed || len(h.acme.orders) != 3 || dev.installs != 2 {
		t.Fatalf("successful order followed by cancellation touched the device: %+v %v", r, err)
	}
	h.acme.beforeOrder = nil
	replacement := s.loadIssued()
	prior := s.loadFailures()
	if replacement == nil || replacement.Equal(firstRefused) || prior == nil || !prior.InstallDeferred ||
		!failedInstallFor(prior, firstRefused) || failedInstallFor(prior, replacement) {
		t.Fatal("returned issuance or previous leaf-specific refusal was lost")
	}
	o.Force = false
	if _, err := Run(t.Context(), dev, o); !errors.Is(err, ErrBackoff) {
		t.Fatalf("expected earlier backoff, got %v", err)
	}
	h.now = prior.NextTry
	for _, down := range []bool{true, false} {
		offline = down
		if r, err := Run(t.Context(), dev, o); !errors.Is(err, ErrInstallIncomplete) || r.Renewed || len(h.acme.orders) != 3 || dev.installs != 2 {
			t.Fatalf("offline=%v returned success or retried without a confirmed replacement: %+v %v", down, r, err)
		}
		if current := s.loadFailures(); current == nil || *current != *prior {
			t.Fatal("discovery-only retry changed the historical refusal")
		}
		if got := s.loadInstalled(); got == nil || !got.Equal(lastConfirmed) {
			t.Fatal("discovery-only retry changed confirmed state")
		}
	}
	o.Force = true
	dev.installErr = nil
	if r, err := Run(t.Context(), dev, o); err != nil || !r.Renewed || len(h.acme.orders) != 4 || dev.installs != 3 || s.loadFailures() != nil {
		t.Fatalf("later successful installation did not clear prior refusal: %+v %v", r, err)
	}
}

func TestRunPendingSurvivesLatestUnattemptedOrder(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		withRefusal, cancelOrder bool
	}{
		{"only pending", false, true},
		{"newer definite refusal", true, false},
		{"newer deferred refusal", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
			offline := false
			h := newHarness(t, func() []byte {
				if offline {
					return nil
				}
				return dev.served
			})
			o := h.opts()
			st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
			if _, err := Run(t.Context(), dev, o); err != nil {
				t.Fatal(err)
			}
			confirmed := st.loadInstalled()
			o.Force = true
			dev.ignore = true
			if r, err := Run(t.Context(), dev, o); err == nil || !r.Renewed {
				t.Fatalf("expected pending verification: %+v %v", r, err)
			}
			pending, pendingPEM := readLeafPEM(st.path("pending-verification", ".pem"))
			if confirmed == nil || pending == nil || pending.Equal(confirmed) {
				t.Fatal("missing distinct confirmed and pending leaves")
			}
			var refusal *x509.Certificate
			if tc.withRefusal {
				dev.installErr = errors.New("fixture definite refusal")
				if _, err := Run(t.Context(), dev, o); err == nil {
					t.Fatal("expected a newer definite refusal")
				}
				refusal = st.loadIssued()
				if !failedInstallFor(st.loadFailures(), refusal) {
					t.Fatal("missing exact refusal")
				}
				if got := readLeaf(st.path("pending-verification", ".pem")); got == nil || !got.Equal(pending) {
					t.Fatal("newer refusal erased pending leaf")
				}
			}
			orders, installs := len(h.acme.orders), dev.installs
			if tc.cancelOrder {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				h.acme.beforeOrder = cancel
				if r, err := Run(ctx, dev, o); !errors.Is(err, context.Canceled) || r.Renewed || dev.installs != installs || len(h.acme.orders) != orders+1 {
					t.Fatalf("latest order did not stop before install: %+v %v", r, err)
				}
				h.acme.beforeOrder = nil
				orders++
			}
			// Reconstruct file-backed state for separate Run invocations.
			st = newState(o.StateDir, dev, o.Domains, o.CADirURL)
			latest, f := st.loadIssued(), st.loadFailures()
			if latest == nil || latest.Equal(pending) || f == nil || (tc.cancelOrder && refusal != nil && latest.Equal(refusal)) {
				t.Fatal("latest order or failure not saved")
			}
			h.now = f.NextTry
			o.Force = false
			offline = true
			want := ErrNotServed
			if tc.withRefusal {
				want = ErrInstallIncomplete
			}
			if r, err := Run(t.Context(), dev, o); !errors.Is(err, want) || r.Renewed {
				t.Fatalf("offline retry hid unresolved attempt: %+v %v", r, err)
			}
			if got := st.loadInstalled(); got == nil || !got.Equal(confirmed) {
				t.Fatal("offline retry changed confirmed leaf")
			}
			dev.served = pendingPEM
			offline = false
			if !tc.withRefusal {
				want = nil
			}
			for _, down := range []bool{false, true} {
				offline = down
				if r, err := Run(t.Context(), dev, o); !errors.Is(err, want) || r.Renewed || len(h.acme.orders) != orders || dev.installs != installs {
					t.Fatalf("offline=%v: wrong reconciliation or unnecessary order: %+v %v", down, r, err)
				}
				if got := st.loadInstalled(); got == nil || !got.Equal(pending) {
					t.Fatal("did not confirm exact older pending leaf")
				}
				if got := st.loadIssued(); got == nil || !got.Equal(latest) {
					t.Fatal("rewound issuance history")
				}
				if tc.withRefusal && !failedInstallFor(st.loadFailures(), refusal) {
					t.Fatal("older reconciliation erased newer refusal")
				}
			}
		})
	}
}

func TestRunStalePendingCannotDemoteLatestConfirmedLeaf(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	older, olderPEM := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	latest, latestPEM := h.ca.issue(t, h.now.Add(-time.Minute), 90*24*time.Hour, o.Domains...)
	if older.Equal(latest) {
		t.Fatal("expected different leaves")
	}
	if err := st.saveIssued(latestPEM); err != nil {
		t.Fatal(err)
	}
	if err := st.saveInstalled(latestPEM); err != nil {
		t.Fatal(err)
	}
	// Reproduce interrupted or failed cleanup of a prior pending marker.
	if err := st.savePendingVerification(olderPEM); err != nil {
		t.Fatal(err)
	}
	dev.served = olderPEM
	if r, err := Run(t.Context(), dev, o); err != nil || r.Renewed || len(h.acme.orders) != 0 {
		t.Fatalf("unexpected renewal decision: %+v %v", r, err)
	}
	if got := st.loadInstalled(); got == nil || !got.Equal(latest) {
		t.Fatal("stale older marker replaced the confirmed latest leaf")
	}
	dev.served = nil
	if r, err := Run(t.Context(), dev, o); err != nil || r.Renewed || len(h.acme.orders) != 0 {
		t.Fatalf("stale marker blocked the confirmed offline path: %+v %v", r, err)
	}
}
