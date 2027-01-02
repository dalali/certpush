package jetkvm

import (
	"errors"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func chainLength(t *testing.T, d certpush.Device) int {
	t.Helper()
	chain, err := certpush.ServedChain(t.Context(), d.Address(), devtest.Domain)
	if err != nil {
		t.Fatal(err)
	}
	return len(chain)
}

// The device says no although it already serves the new certificate. The error
// has the device's refusal, a look at the served certificate shows the truth,
// and the next run, when there is room again, works and lasts.
func TestRefusalAfterTheChange(t *testing.T) {
	e := devtest.Start(t, "jetkvm", fakedev.Options{})
	d := build(t)
	if err := devtest.Install(d, devtest.Issue(true)); err != nil {
		t.Fatal(err)
	}
	if err := e.SetFaults("settings-not-saved"); err != nil {
		t.Fatal(err)
	}
	c := devtest.Issue(true)
	err := devtest.Install(d, c)
	if err == nil || !strings.Contains(err.Error(), "JSON-RPC code -32603") {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
	if errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Error("bug #858 is gone: make this what the test wants")
	} else {
		t.Log("open bug #858: reads as a refusal: ", err)
	}
	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	last := devtest.Issue(false)
	if err := devtest.Install(d, last); err != nil {
		t.Fatal(err)
	}
	e.Restart()
	devtest.Serves(t, d, last)
}

// The storage loses a certificate, or its chain, and the device can't say so.
// certpush can only see it after the restart. Whatever came back then, the
// next run works.
func TestStorageThatLosesIt(t *testing.T) {
	for _, c := range []struct {
		fault string
		stays bool // the certificate, without its chain
	}{{"file-not-saved", false}, {"chain-not-saved", true}} {
		t.Run(c.fault, func(t *testing.T) {
			e := devtest.Start(t, "jetkvm", fakedev.Options{})
			d := build(t)
			first, second, third := devtest.Issue(true), devtest.Issue(true), devtest.Issue(true)
			if err := devtest.Install(d, first); err != nil {
				t.Fatal(err)
			}
			if err := e.SetFaults(c.fault); err != nil {
				t.Fatal(err)
			}
			if err := devtest.Install(d, second); err != nil {
				t.Fatal(err)
			}
			devtest.Serves(t, d, second)
			whole := chainLength(t, d)
			e.Restart()
			if c.stays {
				devtest.Serves(t, d, second)
				if n := chainLength(t, d); n != 1 || whole < 2 {
					t.Fatalf("%d certificates are served after the restart, and %d before it", n, whole)
				}
			} else {
				devtest.Serves(t, d, first)
			}
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			if err := devtest.Install(d, third); err != nil {
				t.Fatal(err)
			}
			e.Restart()
			devtest.Serves(t, d, third)
			if n := chainLength(t, d); n != whole {
				t.Errorf("%d certificates are served, want %d", n, whole)
			}
		})
	}
}
