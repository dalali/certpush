package arubacx

import (
	"strings"
	"testing"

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
					{Name: "import unconfirmed", Fault: "import", Want: "certificate import outcome unknown; HTTPS binding not changed"},
					{Name: "not valid", Fault: "commit", Want: "not valid; previous HTTPS binding restored", RollsBack: true},
					{Name: "not served", Fault: "not-served", Want: "did not serve the new leaf; previous HTTPS binding restored"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "mismatched private key"},
					{Name: "connection lost in the import", Fault: "drop-import", Want: "import outcome unknown"},
					{Name: "connection lost after the binding", Fault: "drop-bind", Want: "outcome unknown", ServesNew: true},
					{Name: "not saved", Fault: "save", Want: "did not confirm success", ServesNew: true},
				}}.Run(t)
		})
	}

	// A renewal prunes a previous verified, unreferenced entry. An import
	// without the documented success receipt retains its candidate instead
	// of guessing that it is safe to delete.
	t.Run("only confirmed current and uncertain candidate retained", func(t *testing.T) {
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
		if len(made) != 2 {
			t.Fatalf("%d entries left, want 2 (current and uncertain candidate)", len(made))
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
	d.verify = devtest.Verify
	return d
}
