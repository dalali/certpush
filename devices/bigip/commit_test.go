package bigip

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// commitRun installs a first certificate, turns fault on, then installs a
// second one with commitWait set to wait. It returns the second install's
// fake's log from the second install on, and that install's error.
func commitRun(t *testing.T, o fakedev.Options, fault string, wait time.Duration) (string, error) {
	t.Helper()
	return commitRunApplied(t, o, fault, wait, false)
}

// commitRunApplied is commitRun for a fault after which the second
// certificate may be served (applied) even though the install fails.
func commitRunApplied(t *testing.T, o fakedev.Options, fault string, wait time.Duration, applied bool) (string, error) {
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
	if installErr != nil && !applied && !devtest.Now(t, d).Equal(leaf) {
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
	if errors.Is(err, errUnconfirmed) || errors.Is(err, certpush.ErrOutcomeUnknown) {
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
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "could not confirm") ||
		!strings.Contains(err.Error(), "still VALIDATING") || !runFile("certpush", ".key").MatchString(err.Error()) {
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
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("want an unconfirmed outcome after the cancel, got %v", err)
	}
	e.Close()
	if rest := after(log.buf.String(), commitLine); strings.Contains(rest, removeLine) || strings.Contains(rest, profileLine) || strings.Contains(rest, saveLine) {
		t.Fatalf("nothing may follow an unconfirmed commit:\n%s", log.buf.String())
	}
}

// runFile matches the downloads path of an upload of object name+ext under
// an install's own suffix.
func runFile(name, ext string) *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(downloads+name) + `-[0-9a-f]{8}` + regexp.QuoteMeta(ext))
}

// The fake applies the commit and drops the answer; afterwards the
// transaction reads 404, so certpush can't tell how it ended: unconfirmed,
// and the files stay.
func TestLostCommitAnswerUnreadableIsUnconfirmed(t *testing.T) {
	log, err := commitRunApplied(t, fakedev.Options{}, "commit-answer-lost", 5*time.Second, true)
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "could not confirm") ||
		!strings.Contains(err.Error(), "reading its state again failed") || !runFile("certpush", ".key").MatchString(err.Error()) {
		t.Fatalf("want an unconfirmed outcome that names the files left, got %v", err)
	}
	rest := after(log, commitLine)
	if !strings.Contains(rest, pollLine) {
		t.Fatalf("the transaction's state was not read after the lost answer:\n%s", log)
	}
	for _, l := range []string{profileLine, saveLine, removeLine} {
		if strings.Contains(rest, l) {
			t.Fatalf("an unconfirmed transaction must not be followed by %q:\n%s", l, log)
		}
	}
}

// The commit's connection drops before the fake takes it, so the
// transaction still reads STARTED. That may be a commit on its way, so
// certpush waits as for any commit; it doesn't end, so the outcome is
// unconfirmed and the files stay.
func TestLostCommitNotTakenWaitsThenUnconfirmed(t *testing.T) {
	log, err := commitRun(t, fakedev.Options{}, "commit-not-taken", 300*time.Millisecond)
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "still STARTED after 300ms") ||
		!runFile("certpush", ".key").MatchString(err.Error()) {
		t.Fatalf("want an unconfirmed outcome after waiting, got %v", err)
	}
	rest := after(log, commitLine)
	if n := strings.Count(rest, pollLine); n < 2 {
		t.Fatalf("want the state read again while waiting, saw %d reads:\n%s", n, log)
	}
	for _, l := range []string{profileLine, saveLine, removeLine} {
		if strings.Contains(rest, l) {
			t.Fatalf("an unconfirmed transaction must not be followed by %q:\n%s", l, log)
		}
	}
}

// The commit's connection drops and the cancel happens while the shared
// fake commits it: the transaction reads 404 afterwards, so the outcome is
// unconfirmed, and nothing follows. The fake drops the answer itself
// (commit-answer-lost): without that, its COMPLETED could reach the client
// before the cancel did, and the test would see a confirmed commit.
func TestCancelDuringCommitUnreadableIsUnconfirmed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := &cancelOn{text: commitLine, cancel: cancel}
	e := devtest.Start(t, "bigip", fakedev.Options{Faults: []string{"commit-answer-lost"}, Log: log})
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.commitWait, cfg.pollEvery = 5*time.Second, 10*time.Millisecond
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(ctx, devtest.Issue(true))
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) {
		t.Fatalf("want an unconfirmed outcome after the cancel, got %v", err)
	}
	e.Close()
	if rest := after(log.buf.String(), commitLine); strings.Contains(rest, removeLine) || strings.Contains(rest, profileLine) || strings.Contains(rest, saveLine) {
		t.Fatalf("nothing may follow an unconfirmed commit:\n%s", log.buf.String())
	}
}

// stubInstall runs one install against this package's own stub (see fake
// in bigip_test.go), for states F5's documents don't give.
func stubInstall(t *testing.T, ctx context.Context, f *fakeBIGIP) error {
	t.Helper()
	srv := fake(t, f)
	// A cancelled poll can outlive Install. Wait for its handler before
	// the caller inspects the fake's recorded state.
	defer srv.Close()
	leaf, key := testcert.SelfSigned("www.example.com")
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Save: true, Insecure: true,
		commitWait: 2 * time.Second, pollEvery: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
}

// The commit was applied but its answer lost; the state then reads
// COMPLETED, so the install goes on.
func TestLostAnswerThenCompletedGoesOn(t *testing.T) {
	f := &fakeBIGIP{drop: "applied", txStates: []string{"COMPLETED"}}
	if err := stubInstall(t, context.Background(), f); err != nil {
		t.Fatalf("a commit that reads COMPLETED must count: %v", err)
	}
	if f.profile == nil || !f.saved || len(f.removed) != 2 {
		t.Fatalf("want the profile changed, the configuration saved and 2 files removed: profile %v, saved %v, removed %v", f.profile, f.saved, f.removed)
	}
}

// After a lost answer the state reads STARTED, then VALIDATING, then
// COMPLETED: certpush waits for the end and goes on.
func TestLostAnswerWaitsWhileStarted(t *testing.T) {
	f := &fakeBIGIP{drop: "applied", txStates: []string{"STARTED", "VALIDATING", "COMPLETED"}}
	if err := stubInstall(t, context.Background(), f); err != nil {
		t.Fatalf("a commit on its way must be waited for: %v", err)
	}
	if want := []string{"state STARTED", "state VALIDATING", "state COMPLETED", "rm", "rm"}; !slices.Equal(f.events, want) {
		t.Fatalf("events %v, want %v", f.events, want)
	}
	if f.profile == nil || !f.saved {
		t.Fatalf("want the profile changed and the configuration saved: profile %v, saved %v", f.profile, f.saved)
	}
}

// After a lost answer the transaction reads UPDATING, still open: the
// commit may still be on its way, so certpush waits for its end and, when
// none comes, keeps the uploaded files and calls the outcome unconfirmed.
func TestLostAnswerStillOpenKeepsFiles(t *testing.T) {
	f := &fakeBIGIP{drop: "before", txStates: []string{"UPDATING"}}
	err := stubInstall(t, context.Background(), f)
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "still UPDATING") || !strings.Contains(err.Error(), "remove ") {
		t.Fatalf("want an unconfirmed outcome naming the files to remove later, got %v", err)
	}
	if slices.Contains(f.events, "rm") {
		t.Fatalf("files removed while the commit could still take them: %v", f.events)
	}
	if f.profile != nil || f.saved {
		t.Fatalf("no profile change or save: profile %v, saved %v", f.profile, f.saved)
	}
}

// When the open transaction then ends FAILED, the uploads go, and the
// error says whether that was confirmed.
func TestLostAnswerOpenThenFailedRemovesFiles(t *testing.T) {
	for name, fail := range map[string]bool{"removed": false, "removal refused": true} {
		t.Run(name, func(t *testing.T) {
			f := &fakeBIGIP{drop: "before", txStates: []string{"UPDATING", "UPDATING", "FAILED"}, failRemove: fail}
			err := stubInstall(t, context.Background(), f)
			if err == nil || !strings.Contains(err.Error(), "nothing changed") || errors.Is(err, errUnconfirmed) || errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("got %v", err)
			}
			if fail != strings.Contains(err.Error(), "removing the uploaded files wasn't confirmed: remove /var/config/rest/downloads/") ||
				!fail != strings.Contains(err.Error(), "the uploaded files were removed") {
				t.Fatalf("got %v", err)
			}
			if n := strings.Count(strings.Join(f.events, ","), "rm"); n != 2 {
				t.Fatalf("events %v, want two removals once FAILED is read", f.events)
			}
		})
	}
}

// After a lost answer the transaction reads FAILED: nothing was applied,
// and the uploads go.
func TestLostAnswerThenFailedChangesNothing(t *testing.T) {
	f := &fakeBIGIP{drop: "before", txStates: []string{"FAILED"}}
	err := stubInstall(t, context.Background(), f)
	if err == nil || !strings.Contains(err.Error(), "nothing changed") || errors.Is(err, errUnconfirmed) || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("want an error that says nothing changed, got %v", err)
	}
	if f.profile != nil || f.saved || len(f.removed) != 2 {
		t.Fatalf("want no profile change, no save and 2 files removed: profile %v, saved %v, removed %v", f.profile, f.saved, f.removed)
	}
}

// The run is cancelled while the device commits; the state then reads
// COMPLETED, so the objects are in place, but neither the profile nor the
// save follow, and the uploads go.
func TestCancelDuringCommitAfterDeviceCompleted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &fakeBIGIP{onCommit: cancel, txStates: []string{"COMPLETED"}}
	err := stubInstall(t, ctx, f)
	if err == nil || !errors.Is(err, context.Canceled) || errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) ||
		!strings.Contains(err.Error(), "objects are in place") || !strings.Contains(err.Error(), "profile was not changed") ||
		!strings.Contains(err.Error(), "configuration was not saved") {
		t.Fatalf("want an error that says the objects are in place but no profile change or save happened, got %v", err)
	}
	if f.profile != nil || f.saved || len(f.removed) != 2 {
		t.Fatalf("want no profile change, no save and 2 files removed: profile %v, saved %v, removed %v", f.profile, f.saved, f.removed)
	}
}

// failStateReads fails every read of a transaction's state.
type failStateReads struct {
	next  http.RoundTripper
	tries atomic.Int32
}

func (f *failStateReads) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/tm/transaction/") {
		f.tries.Add(1)
		return nil, errors.New("test: state read refused")
	}
	return f.next.RoundTrip(r)
}

// The commit's answer is lost and the state read after it fails too: the
// outcome stays unconfirmed and the files stay for the device.
func TestLostAnswerAndFailedStateReadIsUnconfirmed(t *testing.T) {
	var log bytes.Buffer
	e := devtest.Start(t, "bigip", fakedev.Options{Faults: []string{"commit-answer-lost"}, Log: &log})
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	rt := &failStateReads{next: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // the fake's factory certificate
	cfg.HTTPClient = &http.Client{Transport: rt, Timeout: 10 * time.Second}
	cfg.commitWait, cfg.pollEvery = 5*time.Second, 10*time.Millisecond
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), devtest.Issue(true))
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "could not confirm") ||
		!strings.Contains(err.Error(), "reading its state again failed") || !runFile("certpush", ".key").MatchString(err.Error()) {
		t.Fatalf("want an unconfirmed outcome after the failed state read, got %v", err)
	}
	if rt.tries.Load() == 0 {
		t.Fatal("the transaction's state was never read after the lost answer")
	}
	e.Close()
	if rest := after(log.String(), commitLine); strings.Contains(rest, removeLine) || strings.Contains(rest, profileLine) || strings.Contains(rest, saveLine) {
		t.Fatalf("nothing may follow an unconfirmed commit:\n%s", log.String())
	}
}

// Two installs at once upload under names of their own, so neither uses
// or removes the other's files, and both go through.
func TestConcurrentInstallsUseOwnUploadNames(t *testing.T) {
	var log syncBuf
	e := devtest.Start(t, "bigip", fakedev.Options{Log: &log})
	newDev := func() *Device {
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		cfg.commitWait, cfg.pollEvery = 5*time.Second, 10*time.Millisecond
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if err := newDev().Install(context.Background(), devtest.Issue(true)); err != nil {
		t.Fatal(err)
	}
	mark := log.Len()
	a, b := newDev(), newDev()
	ca, cb := devtest.Issue(true), devtest.Issue(true)
	var wg sync.WaitGroup
	var errA, errB error
	wg.Go(func() { errA = a.Install(context.Background(), ca) })
	wg.Go(func() { errB = b.Install(context.Background(), cb) })
	wg.Wait()
	e.Close()
	text := log.String()[mark:]
	if errA != nil || errB != nil {
		t.Fatalf("both installs must go through: %v; %v\n%s", errA, errB, text)
	}
	names := map[string]bool{}
	for l := range strings.Lines(text) {
		if _, n, ok := strings.Cut(l, "POST /mgmt/shared/file-transfer/uploads/"); ok {
			names[strings.TrimSpace(n)] = true
		}
	}
	if len(names) != 6 {
		t.Fatalf("want 6 upload names, 3 per install, got %d: %v", len(names), names)
	}
}

// syncBuf is a log two installs may write at once.
type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuf) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Len()
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// An install that worked but whose uploaded copies couldn't be confirmed
// removed succeeds, and its Note says which files to remove.
func TestUnconfirmedRemovalAfterSuccessIsNoted(t *testing.T) {
	f := &fakeBIGIP{failRemove: true}
	srv := fake(t, f)
	leaf, key := testcert.SelfSigned("www.example.com")
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Save: true, Insecure: true,
		commitWait: 2 * time.Second, pollEvery: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	n := d.Note()
	if !strings.Contains(n, "removing its uploaded copies wasn't confirmed") || strings.Count(n, "/var/config/rest/downloads/") != 2 || strings.Contains(n, "fake:") {
		t.Fatalf("note %q", n)
	}
	f.failRemove = false
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if n := d.Note(); n != "" {
		t.Fatalf("a later clean install kept the note: %q", n)
	}
}

// A commit answered with a 4xx other than 400 may come after the work
// began: the transaction is read back, and a COMPLETED one goes on.
func TestCommitOther4xxIsReadBack(t *testing.T) {
	for _, code := range []int{401, 403, 404, 408, 409, 429} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			f := &fakeBIGIP{commitStatus: code, txStates: []string{"COMPLETED"}}
			if err := stubInstall(t, context.Background(), f); err != nil {
				t.Fatalf("got %v", err)
			}
			if !strings.Contains(strings.Join(f.events, ","), "state COMPLETED") || !f.saved {
				t.Fatalf("events %v, saved %v", f.events, f.saved)
			}
		})
	}
}

// Only iControl REST's own 400, with its error body, is a refusal that
// changed nothing. A bare 400 (from something in between) is read back.
func TestCommit400NeedsTheDevicesErrorBody(t *testing.T) {
	refused := &fakeBIGIP{commitStatus: 400, commitBody: `{"code":400,"message":"fake: not valid","errorStack":[],"apiError":3}`, txStates: []string{"COMPLETED"}}
	if err := stubInstall(t, context.Background(), refused); err == nil || errors.Is(err, errUnconfirmed) || errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(strings.Join(refused.events, ","), "state") {
		t.Fatalf("iControl's refusal: got %v, events %v", err, refused.events)
	}
	bare := &fakeBIGIP{commitStatus: 400, commitBody: "fake: bad request", txStates: []string{"COMPLETED"}}
	if err := stubInstall(t, context.Background(), bare); err != nil || !strings.Contains(strings.Join(bare.events, ","), "state COMPLETED") {
		t.Fatalf("a bare 400: got %v, events %v", err, bare.events)
	}
}

// When the objects are in place but the save fails, the error also names
// the uploaded copies whose removal wasn't confirmed: Note isn't shown after
// an error.
func TestFailedSaveNamesUnconfirmedRemovals(t *testing.T) {
	f := &fakeBIGIP{failRemove: true, failSave: true}
	err := stubInstall(t, context.Background(), f)
	if err == nil || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "save configuration") || strings.Count(err.Error(), "/var/config/rest/downloads/") != 2 {
		t.Fatalf("got %v", err)
	}
}

// Note can be read while another Install runs: each install keeps its own
// clean-up result and publishes the note once it ends.
func TestNoteDuringAnotherInstall(t *testing.T) {
	f := &fakeBIGIP{failRemove: true}
	srv := fake(t, f)
	leaf, key := testcert.SelfSigned("www.example.com")
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Insecure: true,
		commitWait: 2 * time.Second, pollEvery: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}) }()
	for i := 0; i < 200; i++ {
		_ = d.Note()
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := d.Note(); !strings.Contains(n, "removing its uploaded copies wasn't confirmed") {
		t.Fatalf("note %q", n)
	}
}
