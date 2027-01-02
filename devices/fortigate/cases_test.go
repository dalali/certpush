package fortigate

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func startMock(t *testing.T, variant string) (*fakedev.Fake, *Device) {
	t.Helper()
	e := devtest.Start(t, "fortigate", fakedev.Options{Variant: variant})
	d, err := build()
	if err != nil {
		t.Fatal(err)
	}
	return e, d.(*Device)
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

// stays wants a plain no that leaves the old certificate in use.
func stays(t *testing.T, d certpush.Device, old certpush.Certificate, want string) {
	t.Helper()
	err := devtest.Install(d, devtest.Issue(true))
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatal(err)
	}
	if errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Error("a refusal reads as an open end: ", err)
	}
	devtest.Serves(t, d, old)
}

// The store has no room for another certificate. With the clean-up on it never
// comes to that. Without it, somebody has to delete one, and then it works.
func TestFullStore(t *testing.T) {
	t.Run("with clean-up", func(t *testing.T) {
		t.Setenv("CERTPUSH_FORTIGATE_CLEANUP", "true")
		e, d := startMock(t, "admin")
		if err := e.SetFaults("full"); err != nil {
			t.Fatal(err)
		}
		for range 8 {
			works(t, d)
		}
	})
	t.Run("without", func(t *testing.T) {
		e, d := startMock(t, "admin")
		if err := e.SetFaults("full"); err != nil {
			t.Fatal(err)
		}
		var old certpush.Certificate
		for range 5 {
			old = works(t, d)
		}
		stays(t, d, old, "import certpush-")
		var out struct {
			Results []struct{ Name string } `json:"results"`
		}
		if err := d.api(t.Context(), http.MethodGet, "/api/v2/cmdb/vpn.certificate/local", nil, &out); err != nil {
			t.Fatal(err)
		}
		if err := d.api(t.Context(), http.MethodDelete, "/api/v2/cmdb/vpn.certificate/local/"+out.Results[0].Name, nil, nil); err != nil {
			t.Fatal(err)
		}
		works(t, d)
	})
}

// A token that may only look changes nothing.
func TestTokenThatMayOnlyLook(t *testing.T) {
	e, d := startMock(t, "admin")
	old := works(t, d)
	if err := e.SetFaults("read-only"); err != nil {
		t.Fatal(err)
	}
	stays(t, d, old, "HTTP 403")
	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	works(t, d)
}

// A power cut before the change is on the disk brings the old certificate
// back, on both listeners. The next run works and lasts.
func TestPowerCutBeforeTheDisk(t *testing.T) {
	for _, variant := range []string{"admin", "sslvpn"} {
		t.Run(variant, func(t *testing.T) {
			e, d := startMock(t, variant)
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
		})
	}
}
