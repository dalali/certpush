package legoflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

type saveFailureDevice struct {
	fakeUploader
	failSave bool
}

func (d *saveFailureDevice) Install(ctx context.Context, c certpush.Certificate) error {
	if err := d.fakeUploader.Install(ctx, c); err != nil {
		return err
	}
	if d.failSave {
		return errors.New("fixture: configuration save refused")
	}
	return nil
}

func TestOfflineProbePreservesDefiniteInstallFailure(t *testing.T) {
	d := &saveFailureDevice{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}}
	var offline bool
	h := newHarness(t, func() []byte {
		if offline {
			return nil
		}
		return d.served
	})
	ctx := context.Background()
	opts := h.opts()
	st := newState(opts.StateDir, d, opts.Domains, opts.CADirURL)
	if _, err := Run(ctx, d, opts); err != nil {
		t.Fatal(err)
	}
	originalPEM := d.served
	original := st.loadInstalled()
	if original == nil {
		t.Fatal("initial certificate was not recorded")
	}

	d.failSave = true
	opts.Force = true
	if _, err := Run(ctx, d, opts); err == nil {
		t.Fatal("the save refusal was not reported")
	}
	h.now = h.now.Add(25 * time.Hour)
	opts.Force = false
	offline = true
	_, err := Run(ctx, d, opts)
	if !errors.Is(err, ErrInstallIncomplete) || strings.Contains(err.Error(), "serves the certificate") {
		t.Errorf("offline result should preserve failure without claiming the served leaf: %v", err)
	}
	if f := st.loadFailures(); f == nil || !f.InstallFailed {
		t.Error("the failed install was cleared while the device was offline")
	}
	offline = false
	replacementPEM := d.served
	d.served = originalPEM
	if _, err := Run(ctx, d, opts); !errors.Is(err, ErrInstallIncomplete) || !strings.Contains(err.Error(), "serves a different certificate") {
		t.Errorf("a temporary return of the old leaf erased the failed replacement: %v", err)
	}
	d.served = replacementPEM
	if _, err := Run(ctx, d, opts); !errors.Is(err, ErrInstallIncomplete) {
		t.Errorf("return of the new leaf did not surface the failed save: %v", err)
	}
	if installed := st.loadInstalled(); installed == nil || !installed.Equal(original) || len(h.acme.orders) != 2 {
		t.Error("the failed replacement was promoted or another order was made")
	}

	d.failSave = false
	opts.Force = true
	if res, err := Run(ctx, d, opts); err != nil || !res.Renewed || st.loadFailures() != nil {
		t.Fatalf("successful remediation did not clear the failure: %v", err)
	}
}

func TestFirstFailedInstallOfflineDuringRecentIssuanceGrace(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"},
		installErr: errors.New("fixture: install refused")}
	h := newHarness(t, func() []byte { return nil })
	o := h.opts()
	st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	if _, err := Run(t.Context(), dev, o); err == nil {
		t.Fatal("failed first install was not reported")
	}
	before := st.loadFailures()
	if before == nil || !before.InstallFailed || st.loadInstalled() != nil || st.loadIssued() == nil {
		t.Fatal("fixture did not record a definite failure without an installed leaf")
	}
	h.now = before.NextTry
	res, err := Run(t.Context(), dev, o)
	if !errors.Is(err, ErrInstallIncomplete) || !strings.Contains(err.Error(), "cannot determine which certificate the device serves") ||
		strings.Contains(err.Error(), "still serves another one") || res.Renewed || len(h.acme.orders) != 1 || dev.installs != 1 {
		t.Fatalf("offline retry did not preserve the failed first install without reordering: %v", err)
	}
	if after := st.loadFailures(); after == nil || *after != *before {
		t.Fatal("offline retry changed the failure record")
	}
}
