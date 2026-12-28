package legoflow

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRunNegativeVerificationTimeoutHasNoSideEffects(t *testing.T) {
	h := newHarness(t, func() []byte { return nil })
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	o := h.opts()
	o.Verify = true
	o.VerifyTimeout = -time.Second
	res, err := Run(context.Background(), dev, o)
	if err == nil || !strings.Contains(err.Error(), "verification timeout") {
		t.Error("expected an option error for the verification timeout")
	}
	if res.Renewed || len(h.acme.orders) != 0 || dev.installs != 0 {
		t.Error("invalid verification timeout reached issuance or installation")
	}
	files, err := os.ReadDir(o.StateDir)
	if err != nil || len(files) != 0 {
		t.Error("invalid verification timeout touched the state directory")
	}
}

func TestOptionsAllowDefaultVerificationTimeout(t *testing.T) {
	h := newHarness(t, func() []byte { return nil })
	o := h.opts()
	o.Verify = true
	o.VerifyTimeout = 0
	if err := checkOptions(&o); err != nil {
		t.Fatalf("zero should still select the default verification timeout: %v", err)
	}
}
