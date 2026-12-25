package ciscoiosxe

import (
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"privileged", "enable"} {
		t.Run(variant, func(t *testing.T) {
			failures := []devtest.Failure{
				{Name: "wrong password", Env: map[string]string{"CERTPUSH_CISCOIOSXE_PASSWORD": "wrong-secret"}, Want: "unable to authenticate"},
				{Name: "import refused", Fault: "import", Want: "import PKCS #12: "},
				{Name: "trustpoint refused", Fault: "commit", Want: "can't use certpush-"},
				{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "does not match"},
				{Name: "connection lost in the import", Fault: "drop-import", Want: "ciscoiosxe: "},
				{Name: "connection lost before the restart", Fault: "drop-bind", Want: "ip http secure-trustpoint"},
				{Name: "not saved", Fault: "save", Want: "did not report [OK]", ServesNew: true},
			}
			if variant == "enable" {
				failures = []devtest.Failure{{Name: "wrong enable password", Env: map[string]string{"CERTPUSH_CISCOIOSXE_ENABLE_PASSWORD": "wrong-secret"}, Want: "enable failed"}}
			}
			devtest.Script{Name: "ciscoiosxe", Options: fakedev.Options{Variant: variant}, Build: fromEnv,
				Secrets: []string{"certpush-fake"}, Failures: failures}.Run(t)
		})
	}

	// A run that lost its connection around the restart is finished by the
	// same run again; without one, the restart isn't repeated.
	for _, fault := range []string{"drop-bind", "drop-restart"} {
		t.Run("same certificate after "+fault, func(t *testing.T) {
			var log strings.Builder
			e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{fault}, Log: &log})
			d, c := fromEnv(t), devtest.Issue(true)
			if err := devtest.Install(d, c); err == nil {
				t.Fatal("no error for a lost connection")
			}
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := devtest.Install(d, c); err != nil {
					t.Fatal(err)
				}
				devtest.Serves(t, d, c)
			}
			e.Close()
			imports, starts := strings.Count(log.String(), "crypto pki import"), strings.Count(log.String(), "web server restarting")
			if imports != 1 || starts != 1 {
				t.Fatalf("%d imports and %d restarts, want 1 of each:\n%s", imports, starts, &log)
			}
		})
	}
	// A run that loses its connection while the server is off turns it on
	// over a new one; when it can't, it says that the server may be off, and
	// a rerun leaves a server alone that is off.
	t.Run("connection lost while off", func(t *testing.T) {
		devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{"drop-restart"}})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err == nil || !strings.Contains(err.Error(), "on again with the new certificate") {
			t.Fatalf("got %v", err)
		}
		devtest.Serves(t, d, c)
	})
	t.Run("connection lost while off, no new one", func(t *testing.T) {
		var log strings.Builder
		e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{"drop-restart-locked"}, Log: &log})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err == nil || !strings.Contains(err.Error(), "may be off now") || strings.Contains(err.Error(), "certpush-fake") {
			t.Fatalf("got %v", err)
		}
		if err := e.SetFaults(); err != nil {
			t.Fatal(err)
		}
		if err := devtest.Install(d, c); err == nil || !strings.Contains(err.Error(), "turn it on") {
			t.Fatalf("got %v", err)
		}
		e.Close()
		if strings.Contains(log.String(), "web server restarting") {
			t.Fatalf("turned on a server that was off:\n%s", &log)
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
	return d
}
