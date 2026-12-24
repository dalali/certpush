package arubacx

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"swap", "restart"} {
		t.Run(variant, func(t *testing.T) {
			devtest.Script{Name: "arubacx", Options: fakedev.Options{Variant: variant}, Build: fromEnv,
				Secrets: []string{"certpush-fake"}, Failures: []devtest.Failure{
					{Name: "wrong password", Env: map[string]string{"CERTPUSH_ARUBACX_PASSWORD": "wrong-secret"}, Want: "authentication failed"},
					{Name: "unknown trust anchor", Env: map[string]string{"CERTPUSH_ARUBACX_TA_PROFILE": "missing"}, Want: "does the trust anchor profile missing exist?"},
					{Name: "import refused", Fault: "import", Want: "rejected certificate import; HTTPS binding not changed"},
					{Name: "not valid", Fault: "commit", Want: "not valid; previous HTTPS binding restored", RollsBack: true},
					{Name: "not served", Fault: "not-served", Want: "did not serve the new leaf; previous HTTPS binding restored"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "mismatched private key"},
					{Name: "connection lost in the import", Fault: "drop-import", Want: "import outcome unknown"},
					{Name: "connection lost after the binding", Fault: "drop-bind", Want: "outcome unknown", ServesNew: true},
					{Name: "not saved", Fault: "save", Want: "did not confirm success", ServesNew: true},
				}}.Run(t)
		})
	}

	// Renewals and refused imports leave one certpush entry on the switch.
	t.Run("nothing left behind", func(t *testing.T) {
		var log strings.Builder
		e := devtest.Start(t, "arubacx", fakedev.Options{Log: &log})
		d := fromEnv(t)
		for _, fault := range []string{"", "import", "commit", "not-served", ""} {
			if fault != "" {
				if err := e.SetFaults(fault); err != nil {
					t.Fatal(err)
				}
			}
			if err := devtest.Install(d, devtest.Issue(true)); (err != nil) != (fault != "") {
				t.Fatalf("fault %q: %v", fault, err)
			}
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
		}
		e.Close()
		made := map[string]bool{}
		for _, l := range strings.Split(log.String(), "\n") {
			if _, n, ok := strings.Cut(l, " no crypto pki certificate "); ok {
				delete(made, n)
			} else if _, n, ok := strings.Cut(l, " crypto pki certificate "); ok {
				made[n] = true
			}
		}
		if len(made) != 1 {
			t.Fatalf("%d entries left, want 1:\n%s", len(made), &log)
		}
	})
}

func fromEnv(t *testing.T) certpush.Device {
	t.Helper()
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// certpush.Verify watches the switch for ten seconds more; the script
	// checks what is served itself.
	d.verify = func(ctx context.Context, addr, name string, want []byte) error {
		leaf, err := certpush.LeafFromPEM(want)
		if err != nil {
			return err
		}
		for range 20 {
			if c, err := certpush.Served(ctx, addr, name); err == nil && c.Equal(leaf) {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
		}
		return errors.New("the old certificate is still served")
	}
	return d
}
