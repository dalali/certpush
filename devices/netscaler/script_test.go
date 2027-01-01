package netscaler

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// fromEnv makes the device from the settings, with a clock that is a second
// further at every run: the files' names have the time in whole seconds. So
// the cases with two runs at once never have both in the same second;
// TestTwoRunsInTheSameSecond does.
func fromEnv() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	cfg.now = func() time.Time { return time.Unix(1_800_000_000+seconds.Add(1), 0) }
	return New(cfg)
}

var seconds atomic.Int64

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
	const late = "#590: a failure after the pair has changed is reported as a definite one"
	devtest.Harder{Name: "netscaler", Build: fromEnv, Bugs: map[string]string{
		"intermediates in the wrong order":          late,
		"another CA's intermediate":                 late,
		"restart after two runs at the same moment": "#628: one run can delete the files that the other has just uploaded",
	}}.Run(t)
}

// After a restart only what was saved is left, and every file that it names
// has to be there.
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
