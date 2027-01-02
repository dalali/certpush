package datapower

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

func start(t *testing.T, o fakedev.Options) (*fakedev.Fake, *Device) {
	t.Helper()
	e := devtest.Start(t, "datapower", o)
	d, err := build()
	if err != nil {
		t.Fatal(err)
	}
	return e, d.(*Device)
}

// kept lists the files that are in the certificate storage.
func kept(t *testing.T, d *Device) (names []string) {
	t.Helper()
	r, err := d.call(t.Context(), http.MethodGet, filePath, "list", nil)
	if err != nil {
		t.Fatal(err)
	}
	file := component(component(r["filestore"])["location"])["file"]
	for _, f := range strings.Split(string(file), `"name":"`)[1:] {
		name, _, _ := strings.Cut(f, `"`)
		names = append(names, name)
	}
	return names
}

// A key or a certificate that the gateway doesn't take: the old certificate
// stays in use, the error says what was being made and that it may still be
// there, and the next run works.
func TestObjectsItRefuses(t *testing.T) {
	for _, c := range []struct {
		name, part string
		shape      testcert.Shape
	}{
		{"an Ed25519 key", "-key", testcert.Shape{Key: "ed25519"}},
		{"expired", "-leaf", testcert.Shape{From: -48 * time.Hour, To: -time.Hour}},
		{"not valid yet", "-leaf", testcert.Shape{From: time.Hour}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, d := start(t, fakedev.Options{Faults: []string{"picky"}})
			first := devtest.Issue(true)
			if err := devtest.Install(d, first); err != nil {
				t.Fatal(err)
			}
			before := len(kept(t, d))
			err := devtest.Install(d, devtest.Shaped(c.shape))
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.part) || !strings.Contains(err.Error(), "before manual removal") {
				t.Fatal(err)
			}
			if len(kept(t, d)) == before {
				t.Error("nothing of the refused run is left, so the error says too much")
			}
			devtest.Serves(t, d, first)
			next := devtest.Issue(true)
			if err := devtest.Install(d, next); err != nil {
				t.Fatal("the next run: ", err)
			}
			devtest.Serves(t, d, next)
		})
	}
}

// A user who may only look: nothing is made, and the error has the refusal.
func TestUserWhoMayOnlyLook(t *testing.T) {
	e, d := start(t, fakedev.Options{Faults: []string{"read-only"}})
	err := devtest.Install(d, devtest.Issue(true))
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatal(err)
	}
	if f := kept(t, d); len(f) != 0 {
		t.Errorf("files are there: %v", f)
	}
	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	c := devtest.Issue(true)
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
}

// A certificate that couldn't be saved is served until the next restart, and
// the old one comes back then. certpush has said so. The next run, which can
// save, lasts.
func TestRestartWithoutSaving(t *testing.T) {
	for _, variant := range []string{"object", "text"} {
		t.Run(variant, func(t *testing.T) {
			e, d := start(t, fakedev.Options{Variant: variant})
			first, second, third := devtest.Issue(true), devtest.Issue(true), devtest.Issue(true)
			if err := devtest.Install(d, first); err != nil {
				t.Fatal(err)
			}
			if err := e.SetFaults("save"); err != nil {
				t.Fatal(err)
			}
			if err := devtest.Install(d, second); err == nil || !strings.Contains(err.Error(), "did not confirm completion") {
				t.Fatal(err)
			}
			devtest.Serves(t, d, second)
			e.Restart()
			devtest.Serves(t, d, first)
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			if err := devtest.Install(d, third); err != nil {
				t.Fatal(err)
			}
			e.Restart()
			devtest.Serves(t, d, third)
		})
	}
}

// Many renewals, one after the other: each works, and the sets before them
// stay in the storage.
func TestManyRenewals(t *testing.T) {
	_, d := start(t, fakedev.Options{})
	for i := range 12 {
		c := devtest.Issue(i%2 == 0)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(i, err)
		}
		devtest.Serves(t, d, c)
	}
	if n := len(kept(t, d)); n != 24 {
		t.Errorf("%d files are there, want a key and a certificate of each of the 12 runs", n)
	}
}
