package pfsense

import (
	"os"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	devtest.Script{Name: "pfsense", Build: fromEnv, Secrets: []string{"certpush-fake"}, Failures: []devtest.Failure{
		{Name: "wrong key", Env: map[string]string{"CERTPUSH_PFSENSE_API_KEY": "wrong-secret"}, Want: "HTTP 401"},
		{Name: "package not installed", Fault: "no-package", Want: "is pfSense-pkg-RESTAPI installed?"},
		{Name: "certificate refused", Fault: "import", Want: "save certificate"},
		{Name: "web GUI not changed", Fault: "commit", Want: "select certificate for the web GUI"},
		{Name: "settings cut short", Fault: "cut-short", Env: map[string]string{"CERTPUSH_TEST_SHORT_SETTLE": "1"}, Want: "the new certificate isn't served"},
		{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "does not match"},
	}}.Run(t)

	t.Run("answer lost in the restart", func(t *testing.T) {
		devtest.Start(t, "pfsense", fakedev.Options{Faults: []string{"commit-cut"}, JobTime: 50 * time.Millisecond})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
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
	d.settle = 10 * time.Second
	if os.Getenv("CERTPUSH_TEST_SHORT_SETTLE") == "1" {
		d.settle = 2 * time.Second
	}
	return d
}
