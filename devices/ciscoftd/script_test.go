package ciscoftd

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"restart", "late-restart", "web-restart", "hidden-certificate"} {
		t.Run(variant, func(t *testing.T) {
			s := devtest.Script{Name: "ciscoftd", Options: fakedev.Options{Variant: variant}, Build: quickly,
				Secrets: []string{"certpush-fake"}, Failures: []devtest.Failure{
					{Name: "wrong password", Env: map[string]string{"CERTPUSH_CISCOFTD_PASSWORD": "wrong-secret"}, Want: "log in"},
					{Name: "upload refused", Fault: "import", Want: "create certificate object: HTTP 422"},
					{Name: "deployment failed", Fault: "commit", Want: "DEPLOY_FAILED"},
					{Name: "deployment hangs", Fault: "commit-hangs", Env: map[string]string{"CERTPUSH_CISCOFTD_DEPLOY_TIMEOUT": "1s"}, Want: "still DEPLOYING"},
					{Name: "somebody else's change", Fault: "others", Want: "not made by certpush"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "does not match"},
					{Name: "upload answer lost", Fault: "import-cut", Want: "ciscoftd: "},
					{Name: "login expires during the run", Fault: "token-expires", Want: "401"},
					{Name: "web UI setting refused", Fault: "web-refused", Want: "422"},
				}}
			if variant == "web-restart" || variant == "hidden-certificate" {
				// These two wait for the web server as long as certpush does
				// outside of tests. The variants above have the failures and
				// the cancelled runs, which would take minutes that way.
				s.Build, s.Failures, s.CancelAfter = fromEnv, nil, []time.Duration{0}
			}
			s.Run(t)
		})
	}
}

// The clean-up waits for the web server to serve the new certificate without
// a break. Here the server restarts late after the deployment, and once more
// as soon as the new certificate shows: the wait starts over, and the object
// of the old certificate is there until it ends.
func TestCleanupWaitsForASteadyWebServer(t *testing.T) {
	const steady = cleanupWait / 3 // what served.Within asks for
	var log lockedLog
	e := devtest.Start(t, "ciscoftd", fakedev.Options{Variant: "late-restart", Log: &log})
	d := fromEnv(t).(*Device)
	next := devtest.Issue(true)
	if err := devtest.Install(d, devtest.Issue(true)); err != nil {
		t.Fatal(err)
	}
	confirm, confirmed := d.confirmHTTPS, false
	d.confirmHTTPS = func(ctx context.Context, leaf []byte) error {
		again := make(chan time.Time, 1)
		go func() {
			for devtest.Verify(ctx, d.Address(), devtest.Domain, leaf) != nil && ctx.Err() == nil {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(steady / 2)
			e.SetRestartTime(cleanupWait / 20) // served.Within looks every 60th
			e.Restart()
			e.SetRestartTime(20 * time.Millisecond)
			again <- time.Now()
		}()
		err := confirm(ctx, leaf)
		if took := time.Since(<-again); took < steady {
			t.Errorf("confirmed %s after a restart, want at least %s", took, steady)
		}
		if n := log.count("DELETE "); n != 0 {
			t.Errorf("%d objects deleted before the web server was steady", n)
		}
		confirmed = err == nil
		return err
	}
	for range 10 {
		e.Settle() // the restart after the one before
		if err := devtest.Install(d, next); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, next)
		if confirmed {
			break
		}
		// The late restart can also meet the clean-up's own first question.
		// Then there is no clean-up, and the next renewal does it.
		next = devtest.Issue(true)
	}
	if n := log.count("DELETE "); !confirmed || n == 0 {
		t.Errorf("confirmed: %t, and %d objects deleted after that", confirmed, n)
	}
}

// lockedLog is a mocked device's log that can be read while it runs.
type lockedLog struct {
	mu  sync.Mutex
	all strings.Builder
}

func (l *lockedLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.all.Write(b)
}

func (l *lockedLog) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.all.String(), s)
}

// quickly is fromEnv with one look at the web server before the clean-up,
// not one of up to 15 seconds.
func quickly(t *testing.T) certpush.Device {
	t.Helper()
	d := fromEnv(t).(*Device)
	d.confirmHTTPS = func(ctx context.Context, leaf []byte) error {
		return devtest.Verify(ctx, d.Address(), devtest.Domain, leaf)
	}
	return d
}

func fromEnv(t *testing.T) certpush.Device {
	t.Helper()
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.pollEvery = 20 * time.Millisecond
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A run whose upload answer was lost leaves the object staged; the same
// certificate again uses that object instead of uploading it a second time.
func TestRerunAfterLostUploadAnswer(t *testing.T) {
	var log strings.Builder
	e := devtest.Start(t, "ciscoftd", fakedev.Options{Faults: []string{"import-cut"}, Log: &log})
	d, c := fromEnv(t), devtest.Issue(true)
	if err := devtest.Install(d, c); err == nil {
		t.Fatal("no error for a lost answer")
	}
	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
	e.Close()
	if n := strings.Count(log.String(), "POST /api/fdm/latest/object/internalcertificates"); n != 1 {
		t.Fatalf("%d uploads, want 1", n)
	}
}

// Every answer is slow: install, then renewals that change the key type.
func TestSlowAnswers(t *testing.T) {
	devtest.Start(t, "ciscoftd", fakedev.Options{Faults: []string{"slow"}})
	d := fromEnv(t)
	for _, rsa := range []bool{true, false, true} {
		c := devtest.Issue(rsa)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	}
}
