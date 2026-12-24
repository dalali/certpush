package netapp

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	// Every run needs its own second for its certificate name.
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	fromEnv := func(t *testing.T) certpush.Device {
		t.Helper()
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		cfg.pollEvery = 5 * time.Millisecond
		cfg.now = func() time.Time { clock = clock.Add(time.Second); return clock }
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, variant := range []string{"9.18", "9.9", "9.18-svm", "9.9-svm"} {
		t.Run(variant, func(t *testing.T) {
			o := fakedev.Options{Variant: variant, JobTime: 20 * time.Millisecond}
			devtest.Script{
				Name:    "netapp",
				Options: o,
				Build:   fromEnv,
				Secrets: []string{"certpush-fake"},
				Failures: []devtest.Failure{
					{Name: "wrong password", Env: map[string]string{"CERTPUSH_NETAPP_PASSWORD": "wrong-secret"}, Want: "6691623"},
					{Name: "install fails", Fault: "import", Want: "3735646"},
					{Name: "switch fails", Fault: "commit", Want: "9830408"},
					{Name: "switch hangs", Fault: "commit-hangs", Env: map[string]string{"CERTPUSH_NETAPP_JOB_TIMEOUT": "50ms"}, Want: "not finished"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "52559976"},
				},
			}.Run(t)

			t.Run("answer lost, then cleanup", func(t *testing.T) {
				e := devtest.Start(t, "netapp", o)
				d := fromEnv(t).(*Device)
				if err := e.SetFaults("commit-cut", "cleanup"); err != nil {
					t.Fatal(err)
				}
				for i, want := range []int{1, 2, 1} {
					if i == 2 { // certificates can be deleted again
						if err := e.SetFaults(); err != nil {
							t.Fatal(err)
						}
					}
					c := devtest.Issue(true)
					if err := devtest.Install(d, c); err != nil {
						t.Fatal(err)
					}
					devtest.Serves(t, d, c)
					recs, err := d.listCerts(context.Background(), url.Values{"name": {"certpush-*"}})
					if err != nil || len(recs) != want {
						t.Fatalf("run %d: %d certpush certificates left, want %d (%v)", i+1, len(recs), want, err)
					}
				}
			})
		})
	}
}

func TestVerifyAddr(t *testing.T) {
	for in, want := range map[string]string{"": "cl1.example.com:443", "svm1.example.com": "svm1.example.com:443", "192.0.2.7:8443": "192.0.2.7:8443", "2001:db8::7": "[2001:db8::7]:443"} {
		d, err := New(Config{BaseURL: "https://cl1.example.com", Username: "u", Password: "p", VerifyAddr: in})
		if err != nil || d.Address() != want {
			t.Errorf("%q: %v %v", in, d.Address(), err)
		}
	}
}
