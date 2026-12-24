package bigip

import (
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
)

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
	return d
}

func TestFullScript(t *testing.T) {
	devtest.Script{
		Name:    "bigip",
		Build:   fromEnv,
		Secrets: []string{"certpush-fake"},
		Failures: []devtest.Failure{
			{Name: "wrong password", Env: map[string]string{"CERTPUSH_BIGIP_PASSWORD": "wrong-secret"}, Want: "HTTP 401"},
			{Name: "login refused", Fault: "login", Want: "HTTP 401"},
			{Name: "upload fails", Fault: "upload", Want: "upload certpush.key"},
			{Name: "transaction fails", Fault: "import", Want: "import fault"},
			{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "belongs to another certificate"},
			// The renewed objects are in use, so they are served from the
			// moment the transaction commits.
			{Name: "profile can't be changed", Fault: "profile", Want: "update profile", ServesNew: true},
			{Name: "save fails", Fault: "save", Want: "save configuration", ServesNew: true},
		},
	}.Run(t)
}
