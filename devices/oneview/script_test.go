package oneview

import (
	"os"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	fromEnv := func(t *testing.T) certpush.Device {
		t.Helper()
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		d.pollEvery, d.taskTimeout, d.verificationTimeout = 5*time.Millisecond, 10*time.Second, 12*time.Second
		switch os.Getenv("CERTPUSH_TEST_ONEVIEW_TIMEOUT") {
		case "task":
			d.taskTimeout = 300 * time.Millisecond
		case "verify":
			d.verificationTimeout = 500 * time.Millisecond
		}
		return d
	}
	o := fakedev.Options{JobTime: 20 * time.Millisecond}
	devtest.Script{
		Name: "oneview", OutcomeIssue: 605,
		Options: o,
		Build:   fromEnv,
		Secrets: []string{"certpush-fake"},
		Failures: []devtest.Failure{
			{Name: "wrong password", Env: map[string]string{"CERTPUSH_ONEVIEW_PASSWORD": "wrong-secret"}, Want: "login: oneview: POST request failed (HTTP 401)"},
			{Name: "no signing request", Fault: "csr", Want: "HTTP 500"},
			{Name: "CA not trusted by OneView", Fault: "unknown-ca", Want: "HTTP 400): OneView refused the certificate. One possible cause"},
			{Name: "import task fails", Fault: "import", Want: "did not complete cleanly (Error)"},
			{Name: "import task hangs", Fault: "import-hangs", Env: map[string]string{"CERTPUSH_TEST_ONEVIEW_TIMEOUT": "task"}, Want: "cannot verify import task completion"},
			{Name: "certificate for another request", Cert: devtest.AnotherRequest, Want: "does not match the appliance CSR key"},
			{Name: "restart with nothing changed", Fault: "cut-short", Env: map[string]string{"CERTPUSH_TEST_ONEVIEW_TIMEOUT": "verify"}, Want: "expected certificate not verified"},
		},
	}.Run(t)

	t.Run("restart before the task is done", func(t *testing.T) {
		devtest.Start(t, "oneview", fakedev.Options{Faults: []string{"restart-early"}, JobTime: time.Second})
		d := fromEnv(t)
		c, err := devtest.InstallCSR(d, nil)
		if err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	})
	// certpush import on its own has no signing request to compare with; the
	// appliance's own check has to stop a certificate for another key.
	t.Run("another key, in a separate run", func(t *testing.T) {
		devtest.Start(t, "oneview", o)
		before := devtest.Now(t, fromEnv(t))
		err := fromEnv(t).(*Device).ImportSigned(t.Context(), devtest.AnotherRequest(certpush.Certificate{}))
		if err == nil {
			t.Fatal("took a certificate for another key")
		}
		if !devtest.Now(t, fromEnv(t)).Equal(before) {
			t.Fatal("the served certificate changed")
		}
	})
}
