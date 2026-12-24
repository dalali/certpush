package fortimanager

import (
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
		d.settle = 600 * time.Millisecond
		return d
	}
	devtest.Script{
		Name:    "fortimanager",
		Build:   fromEnv,
		Chain:   1,
		Secrets: []string{"certpush-fake-token"},
		Failures: []devtest.Failure{
			{Name: "wrong token", Env: map[string]string{"CERTPUSH_FORTIMANAGER_TOKEN": "wrong-secret"}, Want: "stage certificate rejected"},
			{Name: "certificate refused", Fault: "import", Want: "stage certificate rejected"},
			{Name: "setting refused", Fault: "commit", Want: "set admin HTTPS certificate rejected"},
			{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "matching PEM certificate and private key"},
			{Name: "connection lost, nothing changed", Fault: "lost", Want: "the new certificate isn't served"},
		},
	}.Run(t)

	t.Run("answer lost", func(t *testing.T) {
		devtest.Start(t, "fortimanager", fakedev.Options{Faults: []string{"cut"}})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	})
}
