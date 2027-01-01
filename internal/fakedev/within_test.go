package fakedev

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A caller whose time is up, before or during the wait, gets its error and
// not a restart or a recovery.
func TestWithin(t *testing.T) {
	over, cancel := context.WithCancel(t.Context())
	cancel()
	e, err := Start("jetkvm", Options{RestartTime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		began := time.Now()
		_ = e.Close()
		if took := time.Since(began); took > 4*time.Second {
			t.Errorf("closing took %s, with a restart of an hour under way", took)
		}
	}()
	before := len(e.Uses(e.Addr()))
	for name, f := range map[string]func(context.Context) error{"settle": e.SettleWithin, "restart": e.RestartWithin, "recover": e.RecoverWithin} {
		if err := f(over); !errors.Is(err, context.Canceled) {
			t.Errorf("%s after the end: %v", name, err)
		}
	}
	if e.web.pending.Load() != 0 {
		t.Error("a restart began after the end")
	}
	soon, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	began := time.Now()
	if err := e.RestartWithin(soon); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a restart that takes longer: %v", err)
	}
	if err := e.RestartWithin(soon); !errors.Is(err, context.DeadlineExceeded) || e.web.pending.Load() != 1 {
		t.Errorf("another one after the end: %v, %d are under way", err, e.web.pending.Load())
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("that took %s", took)
	}
	if now := len(e.Uses(e.Addr())); now != before {
		t.Errorf("%d certificates came into use meanwhile", now-before)
	}
}

// On an SSH host the same holds for the recovery.
func TestRecoverWithin(t *testing.T) {
	h := newHostClient(t, "unifi")
	h.must("mkdir "+hostLock, "")
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if err := h.e.RecoverWithin(over); !errors.Is(err, context.Canceled) {
		t.Errorf("after the end: %v", err)
	}
	if ours, _, _ := h.e.Inventory(); ours != 1 {
		t.Errorf("%d things are left, want the lock", ours)
	}
	if err := h.e.RecoverWithin(t.Context()); err != nil {
		t.Error(err)
	}
	if ours, _, _ := h.e.Inventory(); ours != 0 {
		t.Errorf("%d things are left after the recovery", ours)
	}
}
