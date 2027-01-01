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

// quick is build with a short wait for a prompt that never comes.
func quick() (certpush.Device, error) {
	d, err := build()
	if err == nil {
		d.(*Device).cfg.Timeout = time.Second
	}
	return d, err
}

var unsaved = map[string]string{
	"refused write memory": "#501: a configuration that can't be saved is reported as a definite failure, although the new certificate is in use",
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "ciscoasa", Build: quick, With: []string{"import", "commit", "other-serial"}, Bugs: unsaved}.Run(t)
}

// A run that is cut off once its trustpoint is there leaves it empty. The next
// one imports into it, and doesn't remove it when that is refused.
func TestEveryStepAfterAnEmptyTrustpoint(t *testing.T) {
	devtest.Steps{Name: "ciscoasa", Build: quick, After: "crypto ca trustpoint", With: []string{"import"}, Bugs: unsaved}.Run(t)
}

// The ASA takes a certificate for each kind of key, so the old one has to be
// unbound when the kind changes.
func TestEveryStepWithAnotherKindOfKey(t *testing.T) {
	devtest.Steps{Name: "ciscoasa", Build: quick, SwitchKeys: true, Bugs: unsaved}.Run(t)
}

// With more than one interface some can have the new certificate already when
// the next one is refused, and get the old one back.
func TestEveryStepOnInterfaces(t *testing.T) {
	devtest.Steps{Name: "ciscoasa", Options: fakedev.Options{Variant: "interfaces"}, Build: quick, With: []string{"commit-second"}, Bugs: unsaved}.Run(t)
}

func TestHarderCases(t *testing.T) {
	// One run's cleanup removes the trustpoint that the other has imported
	// and not bound yet. The other then puts the old binding back, over the
	// one of the run that worked. It happens now and then.
	const undone = "#501: two runs at once can undo each other"
	devtest.Harder{Name: "ciscoasa", Build: quick, Bugs: map[string]string{
		"a second run early in the first":           undone,
		"a second run halfway through the first":    undone,
		"two runs at the same moment":               undone,
		"restart after two runs at the same moment": undone,
	}}.Run(t)
}

func build() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	cfg.Timeout = 10 * time.Second
	d, err := New(cfg)
	if err != nil {
		return nil, err
	}
	d.verify = devtest.Verify
	return d, nil
}

func fromEnv(t *testing.T) certpush.Device {
	t.Helper()
	d, err := build()
	if err != nil {
		t.Fatal(err)
	}
	return d
}
