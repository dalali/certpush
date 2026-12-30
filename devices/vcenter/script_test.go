package vcenter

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
		cfg.settle = 10 * time.Second
		if os.Getenv("CERTPUSH_TEST_SHORT_SETTLE") == "1" {
			cfg.settle = 600 * time.Millisecond
		}
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	devtest.Script{
		Name:    "vcenter",
		Build:   fromEnv,
		RSAOnly: true,
		Secrets: []string{"certpush-fake"},
		Failures: []devtest.Failure{
			{Name: "wrong password", Env: map[string]string{"CERTPUSH_VCENTER_PASSWORD": "wrong-secret"}, Want: "login: HTTP 401"},
			{Name: "session ended", Fault: "expired", Want: "replace certificate: HTTP 401"},
			{Name: "refused", Fault: "import", Want: "replace certificate: HTTP 400"},
			{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "a matching PEM certificate and private key are required"},
			{Name: "ECDSA key", Cert: func(certpush.Certificate) certpush.Certificate { return devtest.Issue(false) }, Want: "needs an RSA key"},
			{Name: "connection lost, nothing replaced", Fault: "lost", Env: map[string]string{"CERTPUSH_TEST_SHORT_SETTLE": "1"}, Want: "the new certificate isn't served"},
		},
	}.Run(t)

	// The certificate was replaced although the call failed.
	for _, fault := range []string{"notify", "cut"} {
		t.Run(fault, func(t *testing.T) {
			devtest.Start(t, "vcenter", fakedev.Options{Faults: []string{fault}})
			d, c := fromEnv(t), devtest.Issue(true)
			if err := devtest.Install(d, c); err != nil {
				t.Fatal(err)
			}
			devtest.Serves(t, d, c)
		})
	}
}
