package datapower

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"object", "text"} {
		t.Run(variant, func(t *testing.T) {
			devtest.Script{Name: "datapower", Options: fakedev.Options{Variant: variant}, Build: fromEnv,
				Chain:   1, // the test CA is a root, which isn't installed; a real intermediate is in the e2e-fakes test
				Secrets: []string{"certpush-fake"}, Failures: []devtest.Failure{
					{Name: "wrong password", Env: map[string]string{"CERTPUSH_DATAPOWER_PASSWORD": "wrong-secret"}, Want: "HTTP 401"},
					{Name: "certificate refused", Fault: "import", Want: "HTTP 400"},
					{Name: "file not there", Fault: "file-lost", Want: "private file creation not confirmed"},
					{Name: "object not there", Fault: "object-lost", Want: "crypto object creation not confirmed"},
					{Name: "profile not changed", Fault: "commit", Want: "activation not confirmed"},
					{Name: "answer lost", Fault: "commit-cut", Want: "activation not confirmed", ServesNew: true},
					{Name: "not served", Fault: "not-served", Want: "the previous credentials are back in the running profile", RollsBack: true},
					{Name: "not saved", Fault: "save", Want: "did not confirm completion", ServesNew: true},
					{Name: "profile shared with the API", Fault: "shared-profile", Want: "separate non-SNI TLS profile"},
					{Name: "profile changed by somebody else", Fault: "others", Want: "refused to replace it"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "matching PEM certificate and private key"},
				}}.Run(t)
		})
	}
}

// A change that somebody makes to the profile while certpush looks at the
// served certificate is not overwritten; a profile that can't be read is
// left alone too.
func TestRollbackLeavesAnotherChange(t *testing.T) {
	prop := configBase + "SSLServerProfile/"
	for _, c := range []struct {
		name, want string
		meanwhile  func(t *testing.T, e *fakedev.Fake, d *Device)
	}{
		{"another change", "somebody else changed the running profile", func(t *testing.T, _ *fakedev.Fake, d *Device) {
			if _, err := d.call(context.Background(), http.MethodPut, prop+d.cfg.Profile+"/Idcred", "fake: another administrator", payload{"Idcred": "somebody-elses"}); err != nil {
				t.Error(err)
			}
		}},
		{"unreadable", "so it was left alone", func(t *testing.T, e *fakedev.Fake, _ *Device) {
			if err := e.SetFaults("login"); err != nil {
				t.Error(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var log strings.Builder
			e := devtest.Start(t, "datapower", fakedev.Options{Log: &log})
			d := fromEnv(t).(*Device)
			before := 0
			d.verify = func(context.Context, string, string, []byte) error {
				c.meanwhile(t, e, d)
				before = strings.Count(log.String(), "PUT ")
				return errors.New("not served")
			}
			err := d.Install(context.Background(), devtest.Issue(true))
			e.Close()
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v", err)
			}
			if before == 0 || strings.Count(log.String(), "PUT ") != before {
				t.Fatalf("wrote to the profile again:\n%s", &log)
			}
		})
	}
}

// A deletion that is answered as done but wasn't stops the cleanup: what the
// object still uses stays, and the error says that it isn't clean.
func TestCleanupStopsAtWhatIsStillThere(t *testing.T) {
	for _, variant := range []string{"object", "text"} {
		t.Run(variant, func(t *testing.T) {
			var log strings.Builder
			e := devtest.Start(t, "datapower", fakedev.Options{Variant: variant, Log: &log, Faults: []string{"not-served", "undeletable"}})
			err := devtest.Install(fromEnv(t), devtest.Issue(true))
			e.Close()
			if err == nil || !strings.Contains(err.Error(), "staged resources was not confirmed") {
				t.Fatalf("got %v", err)
			}
			if n := strings.Count(log.String(), "DELETE "); n != 1 {
				t.Fatalf("%d deletions, want 1:\n%s", n, &log)
			}
		})
	}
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

// A confirmed restoration reclaims this run's known-unused resources.
// An unconfirmed stage must retain dependencies instead of guessing absence.
func TestCleansUpAfterItself(t *testing.T) {
	for _, variant := range []string{"object", "text"} {
		for _, fault := range []string{"import", "not-served"} {
			t.Run(variant+"/"+fault, func(t *testing.T) {
				e := devtest.Start(t, "datapower", fakedev.Options{Variant: variant})
				d := fromEnv(t).(*Device)
				d.verifyTimeout = 200 * time.Millisecond
				if err := e.SetFaults(fault); err != nil {
					t.Fatal(err)
				}
				err := d.Install(context.Background(), devtest.Issue(true))
				if err == nil || strings.Contains(err.Error(), "cleanup") {
					t.Fatalf("got %v", err)
				}
				if fault == "import" && (!errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "retain")) {
					t.Fatalf("unconfirmed create did not warn about retained resources: %v", err)
				}
				r, err := d.call(context.Background(), http.MethodGet, filePath, "list", nil)
				if err != nil {
					t.Fatal(err)
				}
				left := component(component(r["filestore"])["location"])["file"]
				if fault == "not-served" && left != nil {
					t.Fatal("confirmed rollback left staged files behind")
				}
				if fault == "import" && left == nil {
					t.Fatal("unconfirmed create discarded staged dependencies")
				}
			})
		}
	}
}
