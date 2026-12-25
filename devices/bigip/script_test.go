package bigip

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
	cfg.commitWait, cfg.pollEvery = 2*time.Second, 10*time.Millisecond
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
			{Name: "transaction fails later", Fault: "import-later", Want: "import-later fault"},
			{Name: "transaction never ends", Fault: "commit-hangs", Want: "could not confirm"},
			// The connection drops before the commit is taken, and the
			// transaction then reads STARTED until the wait runs out.
			{Name: "commit not taken", Fault: "commit-not-taken", Want: "still STARTED"},
			// Applied, then the answer is lost and the transaction reads
			// 404: certpush can't tell, though the new objects serve.
			{Name: "commit answer lost", Fault: "commit-answer-lost", Want: "could not confirm", ServesNew: true},
			{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "belongs to another certificate"},
			// The renewed objects are in use, so they are served from the
			// moment the transaction commits.
			{Name: "profile can't be changed", Fault: "profile", Want: "update profile", ServesNew: true},
			{Name: "save fails", Fault: "save", Want: "save configuration", ServesNew: true},
		},
	}.Run(t)
}

// TestFullScriptSlowCommit runs the script on a BIG-IP whose transactions
// take a while to end after the commit.
func TestFullScriptSlowCommit(t *testing.T) {
	devtest.Script{Name: "bigip", Options: fakedev.Options{JobTime: 50 * time.Millisecond}, Build: fromEnv, Secrets: []string{"certpush-fake"}}.Run(t)
}
