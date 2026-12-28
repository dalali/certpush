package legoflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certificate"
	"golang.org/x/crypto/ssh"
)

// A definite install failure stays with its certificate when a later forced
// run fails at the order: that run issued nothing, so the failed install
// still counts, and the next ordinary run still reports it.
func TestOrderErrorKeepsADefiniteInstallFailure(t *testing.T) {
	dev := &appliesThenFails{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}, err: errors.New("fake: the configuration could not be saved")}
	h := newHarness(t, func() []byte { return dev.served })
	if _, err := Run(context.Background(), dev, h.opts()); err == nil {
		t.Fatal("the install error was lost")
	}
	h.now = t0.Add(time.Hour)
	o := h.opts()
	o.Force = true
	h.acme.errs = []error{errors.New("fake: the CA is down")}
	if _, err := Run(context.Background(), dev, o); err == nil {
		t.Fatal("the order error was lost")
	}
	if f := newState(o.StateDir, dev, o.Domains, o.CADirURL).loadFailures(); f == nil || !f.InstallFailed {
		t.Fatalf("the order error cleared the install failure: %+v", f)
	}
	h.now = t0.Add(30 * 24 * time.Hour) // past every wait, not due yet
	res, err := Run(context.Background(), dev, h.opts())
	if !errors.Is(err, ErrInstallIncomplete) || res.Renewed {
		t.Fatalf("want the install failure reported, got renewed=%v, %v", res.Renewed, err)
	}
	// The reason given is the install's, not the later order's.
	if !strings.Contains(err.Error(), "(the device: ") || strings.Contains(err.Error(), "getting the certificate") {
		t.Fatalf("the reason is not the install's: %v", err)
	}
}

// A stopped run orders nothing and installs nothing: not when it is stopped
// before it starts, not when it is stopped while it gets ready, and not
// before the fallback order without the ARI field.
func TestStoppedRunMakesNoOrder(t *testing.T) {
	t.Run("before it starts", func(t *testing.T) {
		dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
		h := newHarness(t, func() []byte { return dev.served })
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := Run(ctx, dev, h.opts()); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
		if len(h.acme.orders) != 0 || dev.installs != 0 {
			t.Fatalf("orders %v, installs %d", h.acme.orders, dev.installs)
		}
		if f := newState(h.opts().StateDir, dev, h.opts().Domains, h.opts().CADirURL).loadFailures(); f != nil {
			t.Fatalf("a stopped run was recorded as a failure: %+v", f)
		}
	})
	t.Run("while it gets ready", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dev := &cancelOnLogin{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}, cancel: cancel}
		h := newHarness(t, func() []byte { return dev.served })
		if _, err := Run(ctx, dev, h.opts()); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
		if len(h.acme.orders) != 0 || dev.installs != 0 {
			t.Fatalf("orders %v, installs %d", h.acme.orders, dev.installs)
		}
	})
	t.Run("after the device's signing request", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dev := &cancelOnCSR{fakeCSRDev: fakeCSRDev{fakeDev: fakeDev{"idrac", "bmc:443"}}, cancel: cancel}
		h := newHarness(t, func() []byte { return dev.served })
		if _, err := Run(ctx, dev, h.opts()); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
		if len(h.acme.orders) != 0 || dev.imports != 0 {
			t.Fatalf("orders %v, imports %d", h.acme.orders, dev.imports)
		}
		if f := newState(h.opts().StateDir, dev, h.opts().Domains, h.opts().CADirURL).loadFailures(); f != nil {
			t.Fatalf("a run stopped before its order was recorded as a failure: %+v", f)
		}
	})
	t.Run("before the fallback order", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		_, err := withoutReplacesOnRefusal(ctx, "id", func(r string) (*certificate.Resource, error) {
			calls++
			cancel()
			return nil, &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "fake: cannot replace this certificate", HTTPStatus: 400}
		})
		if calls != 1 || !errors.Is(err, context.Canceled) {
			t.Fatalf("%d orders, %v", calls, err)
		}
	})
}

// cancelOnLogin ends the run's context while its login is tried, as a user
// stopping certpush at that moment.
type cancelOnLogin struct {
	fakeUploader
	cancel context.CancelFunc
}

func (d *cancelOnLogin) CheckLogin(context.Context) error {
	d.cancel()
	return nil
}

// cancelOnCSR ends the run's context as the device hands over its signing
// request: the order is the next step.
type cancelOnCSR struct {
	fakeCSRDev
	cancel context.CancelFunc
}

func (d *cancelOnCSR) GenerateCSR(ctx context.Context, req certpush.CSRRequest) ([]byte, error) {
	b, err := d.fakeCSRDev.GenerateCSR(ctx, req)
	d.cancel()
	return b, err
}

// A provider that turns a cancel into an error of its own, without the
// cancel in it, doesn't make the install a definite failure: the run's own
// context had ended, so the outcome is open.
func TestInstallErrorAfterTheRunEndedIsOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dev := &swallowsCancel{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}, cancel: cancel}
	h := newHarness(t, func() []byte { return dev.served })
	if _, err := Run(ctx, dev, h.opts()); err == nil {
		t.Fatal("the install error was lost")
	}
	if f := newState(h.opts().StateDir, dev, h.opts().Domains, h.opts().CADirURL).loadFailures(); f == nil || f.InstallFailed {
		t.Fatalf("a stopped install was recorded as a definite failure: %+v", f)
	}
}

// swallowsCancel puts the certificate in place, then the run is stopped, and
// it reports a failure in its own words.
type swallowsCancel struct {
	fakeUploader
	cancel context.CancelFunc
}

func (d *swallowsCancel) Install(ctx context.Context, c certpush.Certificate) error {
	_ = d.fakeUploader.Install(ctx, c)
	d.cancel()
	return errors.New("fake: request failed")
}

// A refusal the device gave stays definite when the run is stopped after it
// arrived: the device answered, so nothing about the outcome is open.
func TestRefusalBeforeTheStopStaysDefinite(t *testing.T) {
	for name, refusal := range map[string]error{
		"HTTP status": fmt.Errorf("fake: save configuration: %w", &httpx.StatusError{Code: 403, Body: "fake: not allowed"}),
		"exit status": fmt.Errorf("fake: reload: %w", &ssh.ExitError{Waitmsg: ssh.Waitmsg{}}),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			dev := &refusesThenStopped{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}, cancel: cancel, err: refusal}
			h := newHarness(t, func() []byte { return dev.served })
			if _, err := Run(ctx, dev, h.opts()); err == nil {
				t.Fatal("the refusal was lost")
			}
			if f := newState(h.opts().StateDir, dev, h.opts().Domains, h.opts().CADirURL).loadFailures(); f == nil || !f.InstallFailed {
				t.Fatalf("a refusal followed by a stop was recorded as open: %+v", f)
			}
			h.now = t0.Add(30 * 24 * time.Hour)
			if _, err := Run(context.Background(), dev, h.opts()); !errors.Is(err, ErrInstallIncomplete) {
				t.Fatalf("the next run: want the install failure reported, got %v", err)
			}
		})
	}
}

// refusesThenStopped puts the certificate in place, gets a refusal for a
// later step, and the run is stopped before it reports that refusal.
type refusesThenStopped struct {
	fakeUploader
	cancel context.CancelFunc
	err    error
}

func (d *refusesThenStopped) Install(ctx context.Context, c certpush.Certificate) error {
	_ = d.fakeUploader.Install(ctx, c)
	d.cancel()
	return d.err
}

// An install error a provider marks with certpush.ErrOutcomeUnknown (an
// answer that doesn't say whether the change took effect) is open, not a
// definite failure, though it is neither a cancel nor a dropped connection.
func TestOutcomeUnknownIsOpen(t *testing.T) {
	err := stageError{stageDevice, fmt.Errorf("fake: upload reply had no details: %w", certpush.ErrOutcomeUnknown)}
	if installFailed(err) {
		t.Fatal("an unknown outcome was taken as a definite failure")
	}
	if !installFailed(stageError{stageDevice, errors.New("fake: refused")}) {
		t.Fatal("a plain refusal is no longer definite")
	}
}

// A gateway's HTTP 502, 503 or 504 (a proxy in front of the device can send
// it without the device's word) doesn't say whether the change took effect:
// with or without a stop after the certificate was put in place, it is open,
// and the next run goes by what the device serves.
func TestGatewayAnswerIsOpen(t *testing.T) {
	gw := fmt.Errorf("fake: save configuration: %w", &httpx.StatusError{Code: 502, Body: "fake: bad gateway"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dev := &refusesThenStopped{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}, cancel: cancel, err: gw}
	h := newHarness(t, func() []byte { return dev.served })
	_, err := Run(ctx, dev, h.opts())
	var se *httpx.StatusError
	if !errors.As(err, &se) || se.Code != 502 || !errors.Is(err, context.Canceled) {
		t.Fatalf("want the gateway answer and the stop, got %v", err)
	}
	if f := newState(h.opts().StateDir, dev, h.opts().Domains, h.opts().CADirURL).loadFailures(); f == nil || f.InstallFailed {
		t.Fatalf("a gateway answer followed by a stop: want an open failure on record, got %+v", f)
	}
	for _, code := range []int{502, 503, 504} {
		if installFailed(stageError{stageDevice, fmt.Errorf("fake: %w", &httpx.StatusError{Code: code})}) {
			t.Fatalf("HTTP %d was taken as a definite failure", code)
		}
	}
	if !installFailed(stageError{stageDevice, fmt.Errorf("fake: %w", &httpx.StatusError{Code: 500})}) {
		t.Fatal("HTTP 500 is no longer definite")
	}
}

type fixtureDeviceRefusal struct{}

func (fixtureDeviceRefusal) Error() string  { return "fixture refused restart" }
func (fixtureDeviceRefusal) DeviceRefused() {}

type cancelingRefusalDevice struct {
	fakeUploader
	cancel context.CancelFunc
}

func (d *cancelingRefusalDevice) Install(context.Context, certpush.Certificate) error {
	d.cancel()
	return fixtureDeviceRefusal{}
}

func TestRenewalRetainsDefiniteDeviceRefusalAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dev := &cancelingRefusalDevice{fakeUploader: fakeUploader{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}}, cancel: cancel}
	h := newHarness(t, func() []byte { return nil })
	o := h.opts()
	_, err := Run(ctx, dev, o)
	var refusal fixtureDeviceRefusal
	if !errors.As(err, &refusal) || errors.Is(err, context.Canceled) {
		t.Fatalf("definitive refusal lost: %v", err)
	}
	if f := newState(o.StateDir, dev, o.Domains, o.CADirURL).loadFailures(); f == nil || !f.InstallFailed {
		t.Fatal("definitive refusal was not recorded")
	}
}
