package netscaler

import (
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// fromEnv uses the normal independent generation source on every run.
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
	devtest.Script{
		Name:  "netscaler",
		Build: build,
		Failures: []devtest.Failure{
			{Name: "wrong password", Env: map[string]string{"CERTPUSH_NETSCALER_PASSWORD": "wrong-secret"}, Want: "HTTP 401"},
			{Name: "user who may only read", Fault: "read-only", Want: "HTTP 403"},
			{Name: "upload refused", Fault: "upload", Want: "netscaler: upload"},
			{Name: "certificate refused", Fault: "import", Want: "error code 1536"},
			{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "error code 1538"},
			{Name: "answer lost", Fault: "import-cut", Want: "run certpush again to finish the chain and save", ServesNew: true},
			{Name: "line lost before the update", Fault: "import-not-taken", Want: "update www"},
			{Name: "a proxy answers", Fault: "import-garbled", Want: "HTTP 502"},
			{Name: "configuration not saved", Fault: "save", Want: "save configuration", ServesNew: true},
		},
	}.Run(t)
}

func TestHarderCases(t *testing.T) {
	// Historical generations are intentionally retained; the shared count
	// bound assumes automatic pruning, which is not safe on NITRO. The
	// other-provider ownership and concurrent restart assertions still run.
	devtest.Harder{Name: "netscaler", Build: fromEnv, PilesUp: true}.Run(t)
}

// After a restart only what was saved is left, and every file that it names
// has to be there. A historical delete fault cannot affect successful
// publication because historical deletion is not attempted.
func TestRestartAfterFailures(t *testing.T) {
	for _, tt := range []struct {
		fault string
		saved bool // the failed run's certificate is the one that is saved
	}{{"import", false}, {"import-cut", false}, {"link", false}, {"intermediate", false}, {"save", false}, {"delete", true}} {
		t.Run(tt.fault, func(t *testing.T) {
			e := devtest.Start(t, "netscaler", fakedev.Options{})
			d := build(t)
			first, second := devtest.Issue(true), newIssuer(t)
			if err := devtest.Install(d, first); err != nil {
				t.Fatal(err)
			}
			if err := e.SetFaults(tt.fault); err != nil {
				t.Fatal(err)
			}
			if err := devtest.Install(d, second); (err == nil) != tt.saved {
				t.Fatalf("install: %v", err)
			}
			e.Restart()
			want := first
			if tt.saved {
				want = second
			}
			if n := devtest.Serves(t, d, want); n != 2 {
				t.Errorf("%d certificates served after the restart, want 2", n)
			}
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			third := devtest.Issue(false)
			if err := devtest.Install(d, third); err != nil {
				t.Fatal("the next run: ", err)
			}
			e.Restart()
			devtest.Serves(t, d, third)
		})
	}
}

// newIssuer is a certificate from a CA that the device hasn't seen.
func newIssuer(t *testing.T) (c certpush.Certificate) {
	t.Helper()
	c.CertPEM, c.ChainPEM, c.KeyPEM = testcert.Issued(true, devtest.Domain)
	return c
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "netscaler", Build: fromEnv, With: []string{"import", "link", "delete"}}.Run(t)
}
