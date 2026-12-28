package legoflow

import (
	"context"
	"errors"
	"testing"

	"github.com/dalali/certpush"
)

type fixtureJobRefusal struct{}

func (fixtureJobRefusal) Error() string  { return "fixture job aborted" }
func (fixtureJobRefusal) DeviceRefused() {}

type canceledJobDevice struct {
	fakeUploader
	cancel context.CancelFunc
}

func (d *canceledJobDevice) Install(context.Context, certpush.Certificate) error {
	d.cancel()
	return fixtureJobRefusal{}
}

func TestRenewalRecordsDefiniteJobReplyDespiteCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dev := &canceledJobDevice{fakeUploader: fakeUploader{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}}, cancel: cancel}
	h := newHarness(t, func() []byte { return nil })
	o := h.opts()
	_, err := Run(ctx, dev, o)
	var refusal fixtureJobRefusal
	if !errors.As(err, &refusal) || errors.Is(err, context.Canceled) {
		t.Fatalf("definitive job refusal lost: %v", err)
	}
	if f := newState(o.StateDir, dev, o.Domains, o.CADirURL).loadFailures(); f == nil || !f.InstallFailed {
		t.Fatal("definitive job refusal was not recorded")
	}
}
