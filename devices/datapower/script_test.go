package datapower

import (
	"testing"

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
					{Name: "certificate refused", Fault: "import", Want: "create staged crypto object returned HTTP 400"},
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
