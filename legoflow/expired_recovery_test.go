package legoflow

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/go-acme/lego/v4/certificate"
)

func TestRecentExpiryRecoveryRespectsBackoffAndDoesNotRepeat(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}, ignore: true}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	o.Verify = false
	st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	_, recent := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	_, dev.served = h.ca.issue(t, h.now.Add(-24*time.Hour-time.Minute), 24*time.Hour, o.Domains...)
	if err := st.saveIssued(recent); err != nil {
		t.Fatal(err)
	}
	if err := st.recordFailure(h.now, errors.New("fixture earlier failure")); err != nil {
		t.Fatal(err)
	}
	f := st.loadFailures()
	if _, err := Run(t.Context(), dev, o); !errors.Is(err, ErrBackoff) || len(h.acme.orders) != 0 {
		t.Fatalf("backoff didn't protect the order: %v", err)
	}
	h.now = f.NextTry
	if res, err := Run(t.Context(), dev, o); err != nil || !res.Renewed || len(h.acme.orders) != 1 {
		t.Fatalf("fresh trusted expiry wasn't scheduled once: %v", err)
	}
	if _, err := Run(t.Context(), dev, o); !errors.Is(err, ErrNotServed) || len(h.acme.orders) != 1 || dev.installs != 1 {
		t.Fatalf("repeated expiry recovery escaped grace: %v", err)
	}
}

func TestExpiredObservationDoesNotBypassGraceWithoutRecentOwnership(t *testing.T) {
	for _, name := range []string{"untrusted", "wrong name", "old expiry", "staging", "unavailable"} {
		t.Run(name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
			h := newHarness(t, func() []byte { return dev.served })
			o := h.opts()
			st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
			_, recent := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
			if err := st.saveIssued(recent); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "untrusted":
				other := newTestCA(t)
				_, dev.served = other.issue(t, h.now.Add(-25*time.Hour), 24*time.Hour, o.Domains...)
			case "wrong name":
				_, dev.served = h.ca.issue(t, h.now.Add(-25*time.Hour), 24*time.Hour, "unrelated.example.test")
			case "staging":
				staging := newTestCANamed(t, "(STAGING) fixture CA")
				trustRoots.AddCert(staging.cert)
				_, dev.served = staging.issue(t, h.now.Add(-25*time.Hour), 24*time.Hour, o.Domains...)
			case "old expiry":
				_, dev.served = h.ca.issue(t, h.now.Add(-72*time.Hour), 24*time.Hour, o.Domains...)
			}
			if _, err := Run(t.Context(), dev, o); !errors.Is(err, ErrNotServed) || len(h.acme.orders) != 0 {
				t.Fatalf("unproven observation bypassed recent-issued grace: %v", err)
			}
		})
	}
}

func TestCanceledExpiryRecoveryDecisionDoesNotConsumeClaim(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}, ignore: true}
	h := newHarness(t, func() []byte { return dev.served })
	opts := h.opts()
	opts.Verify = false
	st := newState(opts.StateDir, dev, opts.Domains, opts.CADirURL)
	_, fresh := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, opts.Domains...)
	_, dev.served = h.ca.issue(t, h.now.Add(-25*time.Hour), 24*time.Hour, opts.Domains...)
	if err := st.saveIssued(fresh); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h.acme.ari = func(*x509.Certificate) (*certificate.RenewalInfoResponse, error) {
		cancel()
		return nil, ctx.Err()
	}
	if _, err := Run(ctx, dev, opts); !errors.Is(err, context.Canceled) || len(h.acme.orders) != 0 {
		t.Fatalf("canceled decision reached issuance: %v", err)
	}
	h.acme.ari = nil
	if res, err := Run(t.Context(), dev, opts); err != nil || !res.Renewed || len(h.acme.orders) != 1 {
		t.Fatalf("canceled decision consumed later recovery: %v", err)
	}
}

var errRecoveryFixtureCSR = errors.New("fixture CSR refused")

type expiryRecoveryCSRFixture struct {
	fakeCSRDev
	failCSR bool
	logins  int
}

func (d *expiryRecoveryCSRFixture) CheckLogin(context.Context) error {
	d.logins++
	return nil
}

func (d *expiryRecoveryCSRFixture) GenerateCSR(ctx context.Context, req certpush.CSRRequest) ([]byte, error) {
	if d.failCSR {
		d.csrs++
		return nil, errRecoveryFixtureCSR
	}
	return d.fakeCSRDev.GenerateCSR(ctx, req)
}

func TestExpiredRecoveryRetryDoesNotGenerateAnotherCSR(t *testing.T) {
	dev := &expiryRecoveryCSRFixture{
		fakeCSRDev: fakeCSRDev{fakeDev: fakeDev{"csr", "fixture.example.test:443"}},
		failCSR:    true,
	}
	var served []byte
	h := newHarness(t, func() []byte { return served })
	o := h.opts()
	o.Verify = false
	st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	_, recent := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	expired, observation := h.ca.issue(t, h.now.Add(-25*time.Hour), 24*time.Hour, o.Domains...)
	served = observation
	if err := st.saveIssued(recent); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(t.Context(), dev, o); !errors.Is(err, errRecoveryFixtureCSR) || dev.csrs != 1 || len(h.acme.orders) != 0 {
		t.Fatalf("CSR failure should not order: csrs=%d orders=%d: %v", dev.csrs, len(h.acme.orders), err)
	}
	if _, err := os.Lstat(st.expiryRecoveryPath(expired)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed CSR consumed or changed the recovery marker: %v", err)
	}
	if f := st.loadFailures(); f != nil {
		h.now = f.NextTry
	}
	dev.failCSR = false
	if res, err := Run(t.Context(), dev, o); err != nil || !res.Renewed || dev.csrs != 2 || len(h.acme.orders) != 1 || dev.imports != 1 {
		t.Fatalf("first actual recovery did not install once: csrs=%d orders=%d imports=%d: %v", dev.csrs, len(h.acme.orders), dev.imports, err)
	}
	logins := dev.logins
	if _, err := Run(t.Context(), dev, o); !errors.Is(err, ErrNotServed) || dev.logins != logins || dev.csrs != 2 || len(h.acme.orders) != 1 || dev.imports != 1 {
		t.Fatalf("claimed recovery performed more work: logins=%d csrs=%d orders=%d imports=%d: %v", dev.logins, dev.csrs, len(h.acme.orders), dev.imports, err)
	}
}
