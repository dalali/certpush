package paloalto

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// Each of these is a plain no that leaves the old certificate in use. The run
// after it works.
func TestPlainRefusals(t *testing.T) {
	shaped := func(s testcert.Shape) func() certpush.Certificate {
		return func() certpush.Certificate { return devtest.Shaped(s) }
	}
	good := func() certpush.Certificate { return devtest.Issue(true) }
	for _, c := range []struct {
		name, fault, want string
		cert              func() certpush.Certificate
	}{
		{"an expired certificate", "picky", "import certpush", shaped(testcert.Shape{From: -48 * time.Hour, To: -time.Hour})},
		{"no subject", "picky", "import certpush", shaped(testcert.Shape{NoCN: true})},
		{"a commit that isn't possible now", "commit-busy", "commit", good},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := devtest.Start(t, "paloalto", fakedev.Options{JobTime: 20 * time.Millisecond, Unattended: 300 * time.Millisecond})
			d, err := build()
			if err != nil {
				t.Fatal(err)
			}
			first := good()
			if err := devtest.Install(d, first); err != nil {
				t.Fatal(err)
			}
			devtest.Serves(t, d, first)
			if c.fault != "" {
				if err := e.SetFaults(c.fault); err != nil {
					t.Fatal(err)
				}
			}
			err = devtest.Install(d, c.cert())
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.want) {
				t.Fatal(err)
			}
			devtest.Serves(t, d, first)
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			next := good()
			if err := devtest.Install(d, next); err != nil {
				t.Fatal("the next run: ", err)
			}
			devtest.Serves(t, d, next)
		})
	}
}

// The longest name that the firewall takes works, and one more letter is
// refused before anything is sent.
func TestLongestName(t *testing.T) {
	log := new(strings.Builder)
	e := devtest.Start(t, "paloalto", fakedev.Options{JobTime: 20 * time.Millisecond, Unattended: 300 * time.Millisecond, Log: log})
	longest := 0
	for n := 64; n > 0 && longest == 0; n-- {
		t.Setenv("CERTPUSH_PALOALTO_CERT_NAME", strings.Repeat("a", n))
		d, err := build()
		if err != nil {
			continue
		}
		longest = n
		c := devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	}
	if longest != 63 {
		t.Errorf("the longest name has %d letters, want 63", longest)
	}
	e.Close()
}
