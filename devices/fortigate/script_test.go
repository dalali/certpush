package fortigate

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	tick := time.Second
	fromEnv := func(t *testing.T) certpush.Device {
		t.Helper()
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		cfg.settle = 10 * time.Second
		if os.Getenv("CERTPUSH_TEST_SHORT_SETTLE") == "1" {
			cfg.settle = 600 * time.Millisecond
		}
		cfg.now = func() time.Time { clock = clock.Add(tick); return clock }
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	failures := []devtest.Failure{
		{Name: "wrong token", Env: map[string]string{"CERTPUSH_FORTIGATE_TOKEN": "wrong-secret"}, Want: "HTTP 401"},
		{Name: "certificate refused", Fault: "import", Want: "import certpush-"},
		{Name: "refused in the body", Fault: "body", Want: "FortiOS refused the request (error"},
		{Name: "intermediate refused", Fault: "intermediate", Want: "could not import its intermediate"},
		{Name: "admin setting refused", Fault: "commit", Want: "could not set it for the admin GUI"},
		{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "import certpush-"},
		{Name: "connection lost, nothing changed", Fault: "lost", Env: map[string]string{"CERTPUSH_TEST_SHORT_SETTLE": "1"}, Want: "the new certificate isn't served"},
	}
	for _, variant := range []string{"admin", "sslvpn"} {
		t.Run(variant, func(t *testing.T) {
			f := failures
			if variant == "sslvpn" {
				f = []devtest.Failure{{Name: "VPN setting refused", Fault: "sslvpn", Want: "could not set it for SSL VPN"}}
			}
			devtest.Script{Name: "fortigate", OutcomeIssue: 593, Options: fakedev.Options{Variant: variant}, Build: fromEnv,
				Secrets: []string{"certpush-fake-token"}, Failures: f}.Run(t)
		})
	}

	t.Run("SSL VPN serves it", func(t *testing.T) {
		e := devtest.Start(t, "fortigate", fakedev.Options{Variant: "sslvpn"})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		chain, err := certpush.ServedChain(t.Context(), e.SecondAddr(), devtest.Domain)
		if err != nil || len(chain) != 2 {
			t.Fatalf("%d certificates: %v", len(chain), err)
		}
		if leaf, _ := certpush.LeafFromPEM(c.CertPEM); !chain[0].Equal(leaf) {
			t.Fatal("SSL VPN serves another certificate")
		}
	})
	cleanup := func(t *testing.T, faults ...string) {
		var log strings.Builder
		e := devtest.Start(t, "fortigate", fakedev.Options{Faults: faults, Log: &log})
		t.Setenv("CERTPUSH_FORTIGATE_CLEANUP", "true")
		d := fromEnv(t)
		for range 3 {
			c := devtest.Issue(true)
			if err := devtest.Install(d, c); err != nil {
				t.Fatal(err)
			}
			devtest.Serves(t, d, c)
		}
		e.Close()
		// The factory certificate isn't certpush's to delete.
		if n := strings.Count(log.String(), "DELETE "); n != 2 || strings.Contains(log.String(), "local/factory") {
			t.Fatalf("%d deletes, want the 2 older certpush certificates:\n%s", n, log.String())
		}
	}
	t.Run("cleanup", func(t *testing.T) { cleanup(t) })
	t.Run("answer lost, then cleanup", func(t *testing.T) { cleanup(t, "cut") })
	// Two runs in the same second make the same name: the second must fail
	// and change nothing.
	t.Run("name in use", func(t *testing.T) {
		tick = 0
		defer func() { tick = time.Second }()
		devtest.Start(t, "fortigate", fakedev.Options{})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
		if err := devtest.Install(d, devtest.Issue(true)); err == nil {
			t.Fatal("overwrote a certificate")
		}
		devtest.Serves(t, d, c)
	})
}
