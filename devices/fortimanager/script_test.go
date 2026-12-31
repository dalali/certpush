package fortimanager

import (
	"os"
	"strings"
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
		d.settle = 10 * time.Second
		if os.Getenv("CERTPUSH_TEST_SHORT_SETTLE") == "1" {
			d.settle = 600 * time.Millisecond
		}
		return d
	}
	devtest.Script{
		Name:    "fortimanager",
		Build:   fromEnv,
		Chain:   1,
		Secrets: []string{"certpush-fake-token"},
		// A cancelled switch reads as refused, although it can go through.
		OutcomeIssue: 595,
		Failures: []devtest.Failure{
			{Name: "wrong token", Env: map[string]string{"CERTPUSH_FORTIMANAGER_TOKEN": "wrong-secret"}, Want: "stage certificate: login refused"},
			{Name: "certificate refused", Fault: "import", Want: "stage certificate rejected"},
			{Name: "setting refused", Fault: "commit", Want: "set admin HTTPS certificate rejected"},
			{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "matching PEM certificate and private key"},
			{Name: "connection lost, nothing changed", Fault: "lost", Env: map[string]string{"CERTPUSH_TEST_SHORT_SETTLE": "1"}, Want: "the new certificate isn't served"},
		},
	}.Run(t)

	// The certificate is seen in use, and the setting isn't sent again.
	for _, fault := range []string{"cut", "cut-answer"} {
		t.Run("answer lost: "+fault, func(t *testing.T) {
			var log strings.Builder
			e := devtest.Start(t, "fortimanager", fakedev.Options{Faults: []string{fault}, Log: &log})
			d, c := fromEnv(t), devtest.Issue(true)
			if err := devtest.Install(d, c); err != nil {
				t.Fatal(err)
			}
			devtest.Serves(t, d, c)
			e.Close()
			if n := strings.Count(log.String(), "set "); n != 1 {
				t.Fatalf("the setting was sent %d times:\n%s", n, &log)
			}
		})
	}
}
