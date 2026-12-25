package bigip

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// commitRun installs a first certificate, turns fault on, then installs a
// second one with commitWait set to wait. It returns the second install's
// fake's log from the second install on, and that install's error.
func commitRun(t *testing.T, o fakedev.Options, fault string, wait time.Duration) (string, error) {
	t.Helper()
	var log bytes.Buffer
	o.Log = &log
	e := devtest.Start(t, "bigip", o)
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.commitWait, cfg.pollEvery = wait, 10*time.Millisecond
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	first := devtest.Issue(true)
	if err := d.Install(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, first)
	if fault != "" {
		if err := e.SetFaults(fault); err != nil {
			t.Fatal(err)
		}
	}
	mark := log.Len()
	installErr := d.Install(context.Background(), devtest.Issue(true))
	leaf, err := certpush.LeafFromPEM(first.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if installErr != nil && !devtest.Now(t, d).Equal(leaf) {
		t.Error("a failed install changed the served certificate")
	}
	e.Close() // before reading the log it writes
	return log.String()[mark:], installErr
}

// after returns the part of log that follows the first line with s.
func after(log, s string) string {
	i := strings.Index(log, s)
	if i < 0 {
		return ""
	}
	return log[i+len(s):]
}

const (
	commitLine  = "PATCH /mgmt/tm/transaction/"
	pollLine    = "GET /mgmt/tm/transaction/"
	profileLine = "PATCH /mgmt/tm/ltm/profile/client-ssl/"
	saveLine    = "POST /mgmt/tm/sys/config"
	removeLine  = "POST /mgmt/tm/util/unix-rm"
)

func TestSlowCommitCompletesBeforeProfileAndSave(t *testing.T) {
	log, err := commitRun(t, fakedev.Options{JobTime: 150 * time.Millisecond}, "", 5*time.Second)
	if err != nil {
		t.Fatalf("a commit that completes later must succeed: %v", err)
	}
	// The state is read until it says COMPLETED; only then are the files
	// removed and the profile and configuration changed.
	rest := after(log, commitLine)
	if !strings.Contains(rest, pollLine) {
		t.Fatalf("the transaction's state was never read:\n%s", log)
	}
	tail := after(rest, pollLine)
	for _, l := range []string{removeLine, profileLine, saveLine} {
		if strings.Index(rest, l) < strings.Index(rest, pollLine) || !strings.Contains(tail, l) {
			t.Fatalf("%q must come after the state is read:\n%s", l, log)
		}
	}
}

func TestSlowCommitThatFailsChangesNothing(t *testing.T) {
	log, err := commitRun(t, fakedev.Options{JobTime: 100 * time.Millisecond}, "import-later", 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "failed") || !strings.Contains(err.Error(), "import-later fault") {
		t.Fatalf("want the transaction's failure, got %v", err)
	}
	if errors.Is(err, errUnconfirmed) {
		t.Fatalf("a failure the device reported is not unconfirmed: %v", err)
	}
	rest := after(log, commitLine)
	if strings.Contains(rest, profileLine) || strings.Contains(rest, saveLine) {
		t.Fatalf("a failed transaction must not be bound or saved:\n%s", log)
	}
	if !strings.Contains(after(rest, pollLine), removeLine) {
		t.Fatalf("once it has failed, the uploaded files must go:\n%s", log)
	}
}

func TestCommitThatNeverEndsIsUnconfirmed(t *testing.T) {
	start := time.Now()
	log, err := commitRun(t, fakedev.Options{}, "commit-hangs", 300*time.Millisecond)
	if !errors.Is(err, errUnconfirmed) || !strings.Contains(err.Error(), "could not confirm") ||
		!strings.Contains(err.Error(), "still VALIDATING") || !strings.Contains(err.Error(), downloads+"certpush.key") {
		t.Fatalf("want an unconfirmed outcome that names the files left, got %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("the wait took %s", time.Since(start))
	}
	rest := after(log, commitLine)
	for _, l := range []string{profileLine, saveLine, removeLine} {
		if strings.Contains(rest, l) {
			t.Fatalf("an unconfirmed transaction must not be followed by %q:\n%s", l, log)
		}
	}
}

// cancelOn is a log that calls cancel once a line with text is written.
type cancelOn struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	text   string
	cancel func()
}

func (c *cancelOn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bytes.Contains(p, []byte(c.text)) {
		c.cancel()
	}
	return c.buf.Write(p)
}

func TestCommitCancelledWhileWaitingIsUnconfirmed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Cancelled when the transaction's state is first read, so after the
	// commit.
	log := &cancelOn{text: pollLine, cancel: cancel}
	e := devtest.Start(t, "bigip", fakedev.Options{Faults: []string{"commit-hangs"}, Log: log})
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.commitWait, cfg.pollEvery = time.Minute, 10*time.Millisecond
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(ctx, devtest.Issue(true))
	if !errors.Is(err, errUnconfirmed) || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("want an unconfirmed outcome after the cancel, got %v", err)
	}
	e.Close()
	if rest := after(log.buf.String(), commitLine); strings.Contains(rest, removeLine) || strings.Contains(rest, profileLine) || strings.Contains(rest, saveLine) {
		t.Fatalf("nothing may follow an unconfirmed commit:\n%s", log.buf.String())
	}
}
