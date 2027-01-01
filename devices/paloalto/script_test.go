package paloalto

import (
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func fromEnv(t *testing.T) certpush.Device {
	t.Helper()
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.pollEvery = 5 * time.Millisecond
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"firewall", "panorama"} {
		t.Run(variant, func(t *testing.T) {
			devtest.Script{
				Name:    "paloalto",
				Options: fakedev.Options{Variant: variant, JobTime: 20 * time.Millisecond, Unattended: time.Second},
				Build:   fromEnv,
				Secrets: []string{"certpush-fake-api-key", "passphrase="},
				Failures: []devtest.Failure{
					{Name: "wrong API key", Env: map[string]string{"CERTPUSH_PALOALTO_API_KEY": "wrong-secret-key"}, Want: "import certpush: HTTP 403 (code 403): the API key was refused"},
					{Name: "login refused", Fault: "login", Want: "import certpush: HTTP 403 (code 403): the API key was refused"},
					{Name: "read-only admin", Fault: "read-only", Want: "PAN-OS reported failure (code 16)"},
					{Name: "import refused", Fault: "import", Want: "import certpush"},
					{Name: "commit fails", Fault: "commit", Want: "finished with FAIL"},
					{Name: "commit hangs", Fault: "commit-hangs", Env: map[string]string{"CERTPUSH_PALOALTO_COMMIT_TIMEOUT": "50ms"}, Want: "after 50ms"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "import certpush: PAN-OS reported failure"},
				},
			}.Run(t)
		})
	}
}

// A partial commit takes only the named admin's changes.
func TestPartialCommit(t *testing.T) {
	devtest.Start(t, "paloalto", fakedev.Options{})
	t.Setenv("CERTPUSH_PALOALTO_COMMIT_ADMIN", "admin")
	d, c := fromEnv(t), devtest.Issue(true)
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)

	// The wrong admin's name commits nothing: the device keeps the old
	// certificate, and certpush's check of the served one is what shows it.
	t.Setenv("CERTPUSH_PALOALTO_COMMIT_ADMIN", "somebody-else")
	before := devtest.Now(t, d)
	if err := devtest.Install(fromEnv(t), devtest.Issue(true)); err != nil {
		t.Fatal(err)
	}
	if !devtest.Now(t, d).Equal(before) {
		t.Fatal("committed another admin's changes")
	}
}
