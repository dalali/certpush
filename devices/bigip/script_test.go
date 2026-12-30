package bigip

import (
	"context"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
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
			// A mismatched pair is now refused locally, before staging.
			{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "a matching PEM certificate and private key are required"},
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

// Verify the new chain itself on the stand-in listener after replacing
// the named chain file, not just the number of certificates served.
// https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_profile_client-ssl.html
func TestBIGIPRotationServesChangedIntermediate(t *testing.T) {
	devtest.Start(t, "bigip", fakedev.Options{})
	d := fromEnv(t)
	for _, rsa := range []bool{true, false, true} {
		leaf, intermediate, key := testcert.Issued(rsa, devtest.Domain)
		cert := certpush.Certificate{CertPEM: leaf, ChainPEM: intermediate, KeyPEM: key}
		if err := devtest.Install(d, cert); err != nil {
			t.Fatal(err)
		}
		if count := devtest.Serves(t, d, cert); count != 2 {
			t.Fatalf("served %d certificates, want two", count)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		got, err := certpush.ServedChain(ctx, d.Address(), devtest.Domain)
		cancel()
		want, parseErr := certpush.LeafFromPEM(intermediate)
		if err != nil || parseErr != nil || len(got) != 2 || !got[1].Equal(want) {
			t.Fatal("the stand-in did not serve the supplied intermediate")
		}
	}
}
