package ciscoftd

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"restart", "late-restart", "web-restart", "hidden-certificate"} {
		t.Run(variant, func(t *testing.T) {
			s := devtest.Script{Name: "ciscoftd", Options: fakedev.Options{Variant: variant}, Build: quickly,
				Secrets: []string{"certpush-fake"}, Failures: []devtest.Failure{
					{Name: "wrong password", Env: map[string]string{"CERTPUSH_CISCOFTD_PASSWORD": "wrong-secret"}, Want: "log in"},
					{Name: "upload refused", Fault: "import", Want: "create certificate object: HTTP 422"},
					{Name: "deployment failed", Fault: "commit", Want: "DEPLOY_FAILED"},
					{Name: "deployment hangs", Fault: "commit-hangs", Env: map[string]string{"CERTPUSH_CISCOFTD_DEPLOY_TIMEOUT": "1s"}, Want: "still DEPLOYING"},
					{Name: "somebody else's change", Fault: "others", Want: "not made by certpush"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "does not match"},
					{Name: "upload answer lost", Fault: "import-cut", Want: "ciscoftd: "},
					{Name: "login expires during the run", Fault: "token-expires", Want: "401"},
					{Name: "web UI setting refused", Fault: "web-refused", Want: "422"},
				}}
			if variant == "web-restart" || variant == "hidden-certificate" {
				// These two wait for the web server as long as certpush does
				// outside of tests. The variants above have the failures and
				// the cancelled runs, which would take minutes that way.
				s.Build, s.Failures, s.CancelAfter = fromEnv, nil, []time.Duration{0}
			}
			s.Run(t)
		})
	}
}

// quickly is fromEnv with one look at the web server before the clean-up,
// not one of up to 15 seconds.
func quickly(t *testing.T) certpush.Device {
	t.Helper()
	d := fromEnv(t).(*Device)
	d.confirmHTTPS = func(ctx context.Context, leaf []byte) error {
		return devtest.Verify(ctx, d.Address(), devtest.Domain, leaf)
	}
	return d
}

func fromEnv(t *testing.T) certpush.Device {
	t.Helper()
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.pollEvery = 20 * time.Millisecond
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A run whose upload answer was lost leaves the object staged; the same
// certificate again uses that object instead of uploading it a second time.
func TestRerunAfterLostUploadAnswer(t *testing.T) {
	var log strings.Builder
	e := devtest.Start(t, "ciscoftd", fakedev.Options{Faults: []string{"import-cut"}, Log: &log})
	d, c := fromEnv(t), devtest.Issue(true)
	if err := devtest.Install(d, c); err == nil {
		t.Fatal("no error for a lost answer")
	}
	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
	e.Close()
	if n := strings.Count(log.String(), "POST /api/fdm/latest/object/internalcertificates"); n != 1 {
		t.Fatalf("%d uploads, want 1", n)
	}
}

// Every answer is slow: install, then renewals that change the key type.
func TestSlowAnswers(t *testing.T) {
	devtest.Start(t, "ciscoftd", fakedev.Options{Faults: []string{"slow"}})
	d := fromEnv(t)
	for _, rsa := range []bool{true, false, true} {
		c := devtest.Issue(rsa)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	}
}
