package devtest

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// Harder runs the harder cases, the script Hard, against a provider's mocked
// device: about ninety runs with unusual certificates, wrong settings, a
// connection that breaks at any point, two runs at the same time, renewals
// in a row and restarts. docs/mocked-devices.md says how to add to it.
type Harder struct {
	// Name is the provider and mocked device's name.
	Name    string
	Options fakedev.Options
	// Build makes the device from the CERTPUSH_* variables.
	Build func() (certpush.Device, error)
	// RSAOnly, LeafOnly, Refuses, Stops, StopReason, Bugs and Limits are Hard's.
	RSAOnly, LeafOnly bool
	RootServed        bool // Real's
	Refuses, Stops    []string
	StopReason        string
	Bugs, Limits      map[string]string
	// Grace is Hard's. Default 1.5 seconds.
	Grace time.Duration
	// Trust is the setting that names the file of root certificates, for a
	// provider that checks the certificate it replaces.
	Trust string
	// PilesUp is set for a device on which every renewal leaves something
	// of certpush behind, as its documentation says.
	PilesUp bool
	// Recover is Hard's: what certpush asks the operator to do.
	Recover func(context.Context) error
	// Settings are more wrong settings than the usual ones.
	Settings []Setting
}

// onlyFrom takes every CERTPUSH_* setting away that isn't the mocked
// device's, for the rest of the test: the cases change each setting they find
// and connect to its address, so one of the person who runs the tests, for a
// real device, may not be among them.
func onlyFrom(t *testing.T, e *fakedev.Fake) {
	own := ours(e.Env())
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if _, ok := own[k]; !ok && strings.HasPrefix(k, "CERTPUSH_") {
			t.Setenv(k, "") // puts the old value back after the test
			if err := os.Unsetenv(k); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Run runs the cases.
func (m Harder) Run(t *testing.T) {
	e := Start(t, m.Name, m.Options)
	if e.Info().Verified {
		// The certificates have the address of this machine, not its name.
		for _, kv := range e.Env() {
			if k, v, _ := strings.Cut(kv, "="); strings.HasPrefix(v, "https://localhost:") {
				t.Setenv(k, strings.Replace(v, "localhost", "127.0.0.1", 1))
			}
		}
	}
	onlyFrom(t, e)
	settings, err := WrongSettings(os.Environ(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &Hard{
		Real: Real{
			Build: m.Build, Domain: Domain, RSAOnly: m.RSAOnly, LeafOnly: m.LeafOnly, RootServed: m.RootServed,
			Mocked: true, Wait: 10 * time.Second, Quiet: 30 * time.Millisecond, Look: 5 * time.Millisecond,
		},
		Refuses: m.Refuses, Stops: m.Stops, StopReason: m.StopReason, Bugs: m.Bugs, Limits: m.Limits, Recover: m.Recover, Grace: m.Grace,
		Settings: append(settings, m.Settings...),
		Timeout:  30 * time.Second, CutTimeout: 3 * time.Second, Cuts: 9, Renewals: 3,
		Pause: 50 * time.Millisecond, Away: 300 * time.Millisecond,
		Restart: func(context.Context) error { e.Restart(); return nil },
	}
	if h.Recover == nil && e.CanRecover() {
		h.Recover, h.AsksRecovery = func(context.Context) error { e.Recover(); return nil }, e.AsksRecovery
	}
	if _, _, ok := e.Inventory(); ok {
		h.Kept = func(context.Context) ([]string, error) {
			_, others, _ := e.Inventory()
			return others, nil
		}
		if !m.PilesUp {
			h.Count = func(context.Context) (int, error) {
				ours, _, _ := e.Inventory()
				return ours, nil
			}
		}
	}
	if m.Trust != "" {
		file := os.Getenv(m.Trust)
		own, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		h.Trust = func(roots []byte) error { return os.WriteFile(file, append(own[:len(own):len(own)], roots...), 0o600) }
		if err := h.Trust(testcert.Roots()); err != nil {
			t.Fatal(err)
		}
	}
	results := h.Run(t)
	for _, r := range results {
		if r.State != Passed {
			t.Logf("%s: %s: %s", r.Case, r.State, r.Outcome)
		}
	}
	t.Log(Totals(results))
}
