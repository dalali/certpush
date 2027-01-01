package jetkvm

import (
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
)

func fromEnv() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	return New(cfg)
}

func build(t *testing.T) certpush.Device {
	t.Helper()
	d, err := fromEnv()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFullScript(t *testing.T) {
	token := func(v string) map[string]string { return map[string]string{"CERTPUSH_JETKVM_ADMIN_TOKEN": v} }
	devtest.Script{
		Name:  "jetkvm",
		Build: build,
		// Nothing but one request, so the moments are early ones.
		CancelAfter: []time.Duration{100 * time.Microsecond, 500 * time.Microsecond, time.Millisecond, 3 * time.Millisecond, 20 * time.Millisecond},
		Failures: []devtest.Failure{
			{Name: "unknown token", Env: token("certpush-fake-other-token"), Want: "HTTP 401"},
			{Name: "token that may only look", Env: token("certpush-fake-view-token"), Want: "HTTP 403"},
			{Name: "token that may not change settings", Env: token("certpush-fake-control-token"), Want: "HTTP 403"},
			{Name: "API access off", Fault: "api-off", Want: "HTTP 403"},
			{Name: "certificate refused", Fault: "import", Want: "JSON-RPC code -32603"},
			{Name: "method unknown", Fault: "old-firmware", Want: "JSON-RPC code -32601"},
			{Name: "busy", Fault: "busy", Want: "not confirmed"},
			{Name: "answer lost", Fault: "import-cut", Want: "not confirmed", ServesNew: true},
			{Name: "line lost before the change", Fault: "import-not-taken", Want: "not confirmed"},
			{Name: "answer that isn't JSON", Fault: "garbled", Want: "not confirmed", ServesNew: true},
			{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "matching private key"},
		},
	}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "jetkvm", Build: fromEnv, Trust: "CERTPUSH_JETKVM_CA_FILE"}.Run(t)
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "jetkvm", Build: fromEnv}.Run(t)
}
