package fortimanager

import (
	"errors"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func start(t *testing.T) (*fakedev.Fake, certpush.Device) {
	t.Helper()
	e := devtest.Start(t, "fortimanager", fakedev.Options{})
	d, err := build()
	if err != nil {
		t.Fatal(err)
	}
	return e, d
}

func works(t *testing.T, d certpush.Device) certpush.Certificate {
	t.Helper()
	c := devtest.Issue(true)
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
	return c
}

// A user without rights and a lock that somebody else has: the old
// certificate stays, and the next run without them works.
func TestNotNow(t *testing.T) {
	for _, c := range []struct {
		fault, want string
		open        bool // certpush doesn't know the number, so it says that the end is open
	}{
		{"read-only", "login refused", false},
		{"locked", "RPC -20055", true},
	} {
		t.Run(c.fault, func(t *testing.T) {
			e, d := start(t)
			old := works(t, d)
			if err := e.SetFaults(c.fault); err != nil {
				t.Fatal(err)
			}
			err := devtest.Install(d, devtest.Issue(true))
			if err == nil || !strings.Contains(err.Error(), c.want) || errors.Is(err, certpush.ErrOutcomeUnknown) != c.open {
				t.Fatal(err)
			}
			devtest.Serves(t, d, old)
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			works(t, d)
		})
	}
}

// A power cut before the change is on the disk brings the old certificate
// back. The next run works and lasts.
func TestPowerCutBeforeTheDisk(t *testing.T) {
	e, d := start(t)
	old := works(t, d)
	if err := e.SetFaults("unsaved"); err != nil {
		t.Fatal(err)
	}
	works(t, d)
	e.Restart()
	devtest.Serves(t, d, old)
	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	last := works(t, d)
	e.Restart()
	devtest.Serves(t, d, last)
}
