package legoflow

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The propagation wait happens once, after lego's check first sees the
// record: not on polls that fail, and not again for the same record.
func TestWaitOnceAfterCheck(t *testing.T) {
	var slept []time.Duration
	wrap := waitOnceAfterCheck(75*time.Second, func(d time.Duration) error { slept = append(slept, d); return nil })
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

// A cancel during the wait ends it at once, and the check fails with the
// cancel, so lego doesn't go on to ask the CA to validate.
func TestPropagationWaitEndsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	wrap := waitOnceAfterCheck(time.Hour, func(d time.Duration) error { return sleepCtx(ctx, d) })
	time.AfterFunc(20*time.Millisecond, cancel)
	start := time.Now()
	ok, err := wrap("example.test", "_acme-challenge.example.test.", "v1", func(string, string) (bool, error) { return true, nil })
	if ok || !errors.Is(err, context.Canceled) || time.Since(start) > 10*time.Second {
		t.Fatalf("got %v, %v after %s", ok, err, time.Since(start))
	}
}
