package ciscoasa

import (
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"fallback", "interfaces", "enable"} {
		t.Run(variant, func(t *testing.T) {
			failures := []devtest.Failure{
				{Name: "wrong password", Env: map[string]string{"CERTPUSH_CISCOASA_PASSWORD": "wrong-secret"}, Want: "unable to authenticate"},
				{Name: "import refused", Fault: "import", Want: "import PKCS #12: "},
				{Name: "binding refused", Fault: "commit", Want: "set ssl trust-point: device reported an error"},
				{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "does not match"},
				{Name: "connection lost in the import", Fault: "drop-import", Want: "ciscoasa: "},
				// In use from the moment it is bound; the next run saves it.
				{Name: "connection lost after the binding", Fault: "drop-bind", Want: "ssl trust-point", ServesNew: true},
				{Name: "not saved", Fault: "save", Want: "did not report [OK]", ServesNew: true},
			}
			if variant == "enable" {
				failures = []devtest.Failure{{Name: "wrong enable password", Env: map[string]string{"CERTPUSH_CISCOASA_ENABLE_PASSWORD": "wrong-secret"}, Want: "enable failed"}}
			}
			devtest.Script{Name: "ciscoasa", Options: fakedev.Options{Variant: variant}, Build: fromEnv,
				Secrets: []string{"certpush-fake"}, Failures: failures}.Run(t)
		})
	}

	// A run that lost its connection after the binding is finished by the
	// same run again: nothing is imported twice, and it is saved.
	t.Run("same certificate after a lost connection", func(t *testing.T) {
		var log strings.Builder
		e := devtest.Start(t, "ciscoasa", fakedev.Options{Faults: []string{"drop-bind"}, Log: &log})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err == nil {
			t.Fatal("no error for a lost connection")
		}
		if err := e.SetFaults(); err != nil {
			t.Fatal(err)
		}
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
		e.Close()
		if imports := strings.Count(log.String(), "crypto ca import"); imports != 1 || !strings.Contains(log.String(), "write memory") {
			t.Fatalf("%d imports:\n%s", imports, &log)
		}
	})
}

func fromEnv(t *testing.T) certpush.Device {
	t.Helper()
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Timeout = 10 * time.Second
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.verify = devtest.Verify
	return d
}
