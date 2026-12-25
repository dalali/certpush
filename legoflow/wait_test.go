package legoflow

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/platform/wait"
)

// The propagation wait happens once, after lego's check first sees the
// record: not on polls that fail, and not again for the same record.
func TestWaitOnceAfterCheck(t *testing.T) {
	var slept []time.Duration
	wrap := waitOnceAfterCheck(context.Background(), 75*time.Second, func(d time.Duration) error { slept = append(slept, d); return nil })
	results := []bool{false, false, true, true}
	calls := 0
	check := func(fqdn, value string) (bool, error) {
		ok := results[calls]
		calls++
		return ok, nil
	}
	for i, want := range results {
		got, err := wrap("example.test", "_acme-challenge.example.test.", "v1", check)
		if err != nil || got != want {
			t.Fatalf("poll %d: got %v, %v", i, got, err)
		}
		if i < 2 && len(slept) != 0 {
			t.Fatalf("waited on a failed poll %d", i)
		}
	}
	if len(slept) != 1 || slept[0] != 75*time.Second {
		t.Fatalf("slept %v, want one 75s wait", slept)
	}
	// Another record waits on its own.
	if ok, _ := wrap("example.test", "_acme-challenge.example.test.", "v2", func(string, string) (bool, error) { return true, nil }); !ok || len(slept) != 2 {
		t.Fatalf("second record: slept %v", slept)
	}
	// An error from the check is passed on with no wait.
	boom := errors.New("lookup failed")
	if _, err := wrap("example.test", "x.", "v3", func(string, string) (bool, error) { return false, boom }); !errors.Is(err, boom) || len(slept) != 2 {
		t.Fatalf("error case: %v, slept %v", err, slept)
	}
}

// A cancel during the wait ends it at once and stops lego's poller: no
// later probe runs, and the poll ends with the cancel, not with a check
// that went on to validation.
func TestPropagationWaitCancelStopsThePoller(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	wrap := waitOnceAfterCheck(ctx, time.Hour, func(d time.Duration) error { return sleepCtx(ctx, d) })
	time.AfterFunc(20*time.Millisecond, cancel)
	probes := 0
	start := time.Now()
	err := wait.For("propagation", 10*time.Second, 10*time.Millisecond, func() (bool, error) {
		return wrap("example.test", "_acme-challenge.example.test.", "v1", func(string, string) (bool, error) {
			probes++
			return true, nil
		})
	})
	if !errors.Is(err, context.Canceled) || probes != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("got %v after %d probes and %s", err, probes, time.Since(start))
	}
	// A cancelled run doesn't probe at all.
	probes = 0
	if stop, err := wrap("example.test", "x.", "v2", func(string, string) (bool, error) { probes++; return true, nil }); !stop || !errors.Is(err, context.Canceled) || probes != 0 {
		t.Fatalf("after the cancel: stop %v, %v, %d probes", stop, err, probes)
	}
}
