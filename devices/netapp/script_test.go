package netapp

import (
	"bytes"
	"context"
	"net/url"
	"strings"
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
					// A refused switch is said at once, not waited on as a
					// restart of the web services.
					{Name: "switch refused", Fault: "switch-forbidden", Env: map[string]string{"CERTPUSH_NETAPP_JOB_TIMEOUT": "1m"}, Want: "HTTP 403"},
				},
			}.Run(t)

			// A job that ended and was deleted answers 404: that is finished.
			t.Run("job deleted after it ends", func(t *testing.T) {
				e := devtest.Start(t, "netapp", o)
				d := fromEnv(t).(*Device)
				if err := e.SetFaults("job-gone"); err != nil {
					t.Fatal(err)
				}
				c := devtest.Issue(true)
				if err := devtest.Install(d, c); err != nil {
					t.Fatal(err)
				}
				devtest.Serves(t, d, c)
			})

			// A user that may not read jobs: the setting decides, at once,
			// not after the job time limit.
			t.Run("jobs can't be read", func(t *testing.T) {
				e := devtest.Start(t, "netapp", o)
				t.Setenv("CERTPUSH_NETAPP_JOB_TIMEOUT", "1m")
				d := fromEnv(t).(*Device)
				if err := e.SetFaults("jobs-forbidden"); err != nil {
					t.Fatal(err)
				}
				c := devtest.Issue(true)
				start := time.Now()
				if err := devtest.Install(d, c); err != nil {
					t.Fatal(err)
				}
				if time.Since(start) > 30*time.Second {
					t.Fatalf("took %s: waited on a job it can't read", time.Since(start))
				}
				devtest.Serves(t, d, c)
			})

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
	for _, c := range []struct{ svm, addr, want string }{
		{"", "", "cl1.example.com:443"},
		{"svm1", "svm1.example.com", "svm1.example.com:443"},
		{"svm1", "192.0.2.7:8443", "192.0.2.7:8443"},
		{"", "2001:db8::7", "[2001:db8::7]:443"},
		{"", "[2001:db8::7]", "[2001:db8::7]:443"},
		{"svm1", "", "error"},
		{"svm1", "https://svm1.example.com", "error"},
		{"svm1", "svm1.example.com:https", "error"},
		{"svm1", "svm1.example.com:0", "error"},
		{"svm1", ":443", "error"},
	} {
		got := "error"
		if d, err := New(Config{BaseURL: "https://cl1.example.com", Username: "u", Password: "p", SVM: c.svm, VerifyAddr: c.addr}); err == nil {
			got = d.Address()
		}
		if got != c.want {
			t.Errorf("SVM %q, address %q: %s, want %s", c.svm, c.addr, got, c.want)
		}
	}
}

// Without a usable address for the SVM nothing is sent to the cluster.
func TestNoAddressNoChange(t *testing.T) {
	for _, addr := range []string{"", "https://svm1"} {
		var log bytes.Buffer
		e := devtest.Start(t, "netapp", fakedev.Options{Variant: "9.18-svm", Log: &log})
		t.Setenv("CERTPUSH_NETAPP_VERIFY_ADDR", addr)
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "ddress") {
			t.Fatalf("%q: got %v", addr, err)
		}
		e.Close()
		if log.Len() > 0 {
			t.Fatalf("%q: the cluster got requests:\n%s", addr, &log)
		}
	}
}
