package arubacx

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

func TestArubaCXUnknownMutationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name          string
		configure     func(*fakeCX)
		verifyFailure bool
		want          string
	}{
		{"create reply lost", func(f *fakeCX) { f.disconnectOnCreate = true }, false, "create certificate entry"},
		{"save applied reply lost", func(f *fakeCX) { f.saveReplyLost = true }, false, "write memory"},
		{"rollback reply lost", func(f *fakeCX) { f.disconnectOnRollback = true }, true, "could not confirm restoration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crt, root := makeChain(t)
			f := &fakeCX{root: root, entries: map[string]tls.Certificate{previous: {}}, running: previous, startup: previous}
			tc.configure(f)
			d := startFake(t, f)
			if tc.verifyFailure {
				d.verify = func(context.Context, string, string, []byte) error { return errors.New("synthetic verify failure") }
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			err := d.Install(ctx, crt)
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "synthetic verify failure") {
				t.Fatalf("unexpected outcome: %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			events := strings.Join(f.events, "\n")
			if strings.Contains(events, "no crypto pki certificate") {
				t.Fatal("unknown outcome attempted deletion")
			}
			if tc.name == "create reply lost" && (f.saves != 0 || strings.Contains(events, "import terminal")) {
				t.Fatal("unconfirmed entry creation dispatched import")
			}
			if tc.name == "save applied reply lost" && (f.saves != 1 || f.running != f.startup || f.running == previous) {
				t.Fatal("unconfirmed save replayed or altered the saved binding")
			}
			if tc.name == "rollback reply lost" && (f.saves != 0 || f.running != previous || strings.Count(events, setHTTPS) != 2) {
				t.Fatal("unconfirmed restoration replayed or saved")
			}
		})
	}
}

func TestArubaCXCancelAfterBindingStopsRollback(t *testing.T) {
	crt, root := makeChain(t)
	f := &fakeCX{root: root, entries: map[string]tls.Certificate{previous: {}}, running: previous, startup: previous}
	d := startFake(t, f)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d.verify = func(context.Context, string, string, []byte) error { cancel(); return context.Canceled }
	err := d.Install(ctx, crt)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("lost disposition: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	events := strings.Join(f.events, "\n")
	if f.running == previous || f.startup != previous || f.saves != 0 || strings.Count(events, setHTTPS) != 1 || strings.Contains(events, "no crypto pki certificate") {
		t.Fatal("rollback/write after canceled verification")
	}
}

func TestArubaCXRollbackRetainsReferencedCandidate(t *testing.T) {
	crt, root := makeChain(t)
	f := &fakeCX{root: root, entries: map[string]tls.Certificate{previous: {}}, running: previous, startup: previous}
	d := startFake(t, f)
	d.verify = func(context.Context, string, string, []byte) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.shared = f.running
		return errors.New("not served")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	err := d.Install(ctx, crt)
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "previous HTTPS binding restored") {
		t.Fatalf("wrong restoration outcome: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running != previous || f.startup != previous || len(f.entries) != 2 || strings.Contains(strings.Join(f.events, "\n"), "no crypto pki certificate") {
		t.Fatal("referenced stage was removed")
	}
}

type shortCXWrite struct{ calls int }

func (w *shortCXWrite) Write(p []byte) (int, error) { w.calls++; return len(p) - 1, nil }

func TestArubaCXPreDispatchAndShortWrite(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	w := &shortCXWrite{}
	c := console{ctx: ctx, w: w}
	err := mutationError(ctx, "arubacx: fixture mutation", c.write([]byte("fixture")))
	if !errors.Is(err, io.ErrShortWrite) || !errors.Is(err, certpush.ErrOutcomeUnknown) || w.calls != 1 {
		t.Fatalf("short write lost outcome/cause: %v", err)
	}
	cancel()
	err = mutationError(ctx, "arubacx: fixture mutation", c.write([]byte("fixture")))
	if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) || w.calls != 1 {
		t.Fatalf("pre-dispatch cancellation: %v", err)
	}
}

func TestArubaCXReboundAfterRollbackStaysUnknown(t *testing.T) {
	crt, root := makeChain(t)
	f := &fakeCX{root: root, entries: map[string]tls.Certificate{previous: {}}, running: previous, startup: previous, rebindAfterRollback: true}
	d := startFake(t, f)
	d.verify = func(context.Context, string, string, []byte) error { return errors.New("not served") }
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	err := d.Install(ctx, crt)
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "could not be reconfirmed") {
		t.Fatalf("contradictory restoration result %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running != f.stagedName || f.startup != previous || f.saves != 0 || len(f.entries) != 2 || strings.Contains(strings.Join(f.events, "\n"), "no crypto pki certificate") {
		t.Fatal("contradictory readback allowed mutation, deletion or save")
	}
}

// The initial binding check succeeds, then TLS verification fails and the
// first read of the rollback path loses its answer. Without authoritative
// running references, retain the new entry rather than assuming restoration.
func TestArubaCXRollbackReadFailureRetainsCandidate(t *testing.T) {
	crt, root := makeChain(t)
	f := &fakeCX{root: root, entries: map[string]tls.Certificate{previous: {}}, running: previous, startup: previous}
	d := startFake(t, f)
	d.verify = func(context.Context, string, string, []byte) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.disconnectOnCheck = true
		return errors.New("synthetic verify failure")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	err := d.Install(ctx, crt)
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "present binding could not be read") ||
		strings.Contains(err.Error(), "synthetic verify failure") {
		t.Fatalf("unconfirmed rollback read: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	events := strings.Join(f.events, "\n")
	if f.running != f.stagedName || f.running == previous || f.startup != previous || len(f.entries) != 2 ||
		f.saves != 0 || strings.Count(events, setHTTPS) != 1 || strings.Contains(events, "no crypto pki certificate") {
		t.Fatal("unconfirmed rollback read allowed restore, deletion, save or replay")
	}
}
