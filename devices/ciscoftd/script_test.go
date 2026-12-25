package ciscoftd

import (
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"restart", "late-restart"} {
		t.Run(variant, func(t *testing.T) {
			devtest.Script{Name: "ciscoftd", Options: fakedev.Options{Variant: variant}, Build: fromEnv,
				Secrets: []string{"certpush-fake"}, Failures: []devtest.Failure{
					{Name: "wrong password", Env: map[string]string{"CERTPUSH_CISCOFTD_PASSWORD": "wrong-secret"}, Want: "log in"},
					{Name: "upload refused", Fault: "import", Want: "create certificate object: ciscoftd: POST /object/internalcertificates: HTTP 422"},
					{Name: "deployment failed", Fault: "commit", Want: "DEPLOY_FAILED"},
					{Name: "deployment hangs", Fault: "commit-hangs", Env: map[string]string{"CERTPUSH_CISCOFTD_DEPLOY_TIMEOUT": "1s"}, Want: "still DEPLOYING"},
					{Name: "somebody else's change", Fault: "others", Want: "their-network"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "does not match"},
				}}.Run(t)
		})
	}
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
