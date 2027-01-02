package devtest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// Steps spoils every single step of a renewal on a mocked device, one at a
// time and in every way that fakedev has: the connection drops before or
// after it, the device refuses it, something strange or half an answer comes
// back, the run is cancelled at it, the device restarts, or another run
// comes and goes before it.
// Whatever happens at whichever step:
//
//   - a run that reports success has its certificate served,
//   - a run that reports a definite failure has left the old one in use,
//   - any other ends with one of the two (or the other run's),
//   - no error tells a secret, and
//   - the next run with the same certificate works, and what it leaves is
//     still served after a restart.
type Steps struct {
	// Name is the provider and mocked device's name.
	Name    string
	Options fakedev.Options
	// Build makes the device from the CERTPUSH_* variables.
	Build func() (certpush.Device, error)
	// ECDSA is set to renew with elliptic curve certificates, not RSA.
	ECDSA bool
	// SwitchKeys is set to change the kind of key with every renewal.
	SwitchKeys bool
	// With names faults of the mocked device. The steps are then spoiled
	// again in a run that has the fault, which shows what happens when the
	// clean-up after a failure fails too.
	With []string
	// After is a step, such as "POST /upload". Every renewal then comes after
	// one with the same certificate that lost its connection right after
	// this step.
	After string
	// OwnContext is set for a provider that works with a context of its own,
	// made from the one it gets, and never asks the latter whether the run may
	// go on. Cancelling between two steps can't be timed there.
	OwnContext bool
	// Bugs are open bugs of the provider. Each has to show, and everything
	// else that is wrong at the same step still fails the test.
	Bugs []StepBug

	// run and grace are how long one run may take, and how much longer all of
	// its end may: half of it to notice, and half to close what it uses. most is how many steps a renewal may have. Zero
	// stands for stepRun, stepGrace and stepMost.
	run, grace time.Duration
	most       int
}

// StepBug is an open bug that shows at a step.
type StepBug struct {
	// Step is how the step's name begins, for example "refused POST /login".
	// With a fault the name begins with "with <fault>, ".
	Step string
	// Wrong is what is wrong there, one of the constants below.
	Wrong StepWrong
	// Why has the issue and a word on it.
	Why string
}

// StepWrong is something that must not happen at any step.
type StepWrong string

// What can be wrong after a step. Only the first ones are likely to be one
// known bug; the others are here for the messages.
const (
	WrongDefinite  StepWrong = "a definite failure was reported, but the new certificate is served"
	WrongSuccess   StepWrong = "success was reported, but the new certificate isn't served"
	WrongThird     StepWrong = "neither the old nor the new certificate is served"
	wrongNothing   StepWrong = "nothing is served"
	wrongOther     StepWrong = "the other run reports a definite failure, but its certificate is served"
	wrongOtherLies StepWrong = "the other run reports success, but its certificate never came into use"
	wrongRestart   StepWrong = "a restart changes the certificate in use"
	wrongSecret    StepWrong = "an error tells a secret"
	wrongSlow      StepWrong = "the run took too long"
	wrongFails     StepWrong = "a run with no step spoiled fails"
	wrongRefusal   StepWrong = "the run that refuses to go on changes the certificate in use"
	wrongNext      StepWrong = "the next run fails"
	wrongNextLies  StepWrong = "the next run reports success, but its certificate isn't served"
	wrongNextStays StepWrong = "the next run's certificate isn't served any more after a restart"
)

const (
	stepRun   = 20 * time.Second
	stepGrace = 30 * time.Second
	stepMost  = 400
)

// errStuck is a run that went on after its time was up.
var errStuck = errors.New("a run went on long after its time was up")

// between is a fault of this side: the run is cancelled at the n-th time that
// it, or something it uses, asks whether it still may go on. That is between
// two steps, where a cancellation from outside comes only by chance.
const between fakedev.StepFault = "cancelled between"

// lateCancel is a context that is cancelled when it is asked for the n-th
// time, and no later than its parent.
type lateCancel struct {
	context.Context
	mu      sync.Mutex
	left    int
	err     error
	reached bool // the n-th time
	done    chan struct{}
}

func newLateCancel(parent context.Context, n int) *lateCancel {
	c := &lateCancel{Context: parent, left: n, done: make(chan struct{})}
	context.AfterFunc(parent, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.end(parent.Err())
	})
	return c
}

// end is for callers that hold c.mu.
func (c *lateCancel) end(err error) {
	if c.err == nil {
		c.err = err
		close(c.done)
	}
}

func (c *lateCancel) Done() <-chan struct{} { return c.done }

func (c *lateCancel) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Context.Err(); err != nil {
		c.end(err)
	}
	if c.err == nil {
		if c.left--; c.left <= 0 {
			c.reached = true
			c.end(context.Canceled)
		}
	}
	return c.err
}

func (c *lateCancel) cancelled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reached
}

// problemsError is nil when there are none.
func problemsError(problems []stepProblem) error {
	var all []error
	for _, p := range problems {
		all = append(all, errors.New(p.String()))
	}
	return errors.Join(all...)
}

// stepCase is one way to spoil the steps, on a mocked device of its own.
type stepCase struct {
	ctx  context.Context // ends the whole case
	s    Steps
	how  fakedev.StepFault
	with string

	count   int // renewals so far
	stuck   atomic.Bool
	e       *fakedev.Fake
	wrong   []string  // what is wrong
	known   []string  // and what is, for a bug that is known
	shown   []StepBug // the known bugs that showed
	stopped error     // why it couldn't go on
}

// stepProblem is what was wrong at a step, and more on it.
type stepProblem struct {
	what   StepWrong
	detail string
}

func (p stepProblem) String() string {
	if p.detail == "" {
		return string(p.what)
	}
	return string(p.what) + ": " + p.detail
}

// issue makes the next renewal's certificate.
func (c *stepCase) issue() certpush.Certificate {
	c.count++
	if c.s.ECDSA || c.s.SwitchKeys && c.count%2 == 1 {
		return Issue(false)
	}
	return issued(testcert.RequestAgain(c.count, Domain, "localhost"))
}

// renew is one renewal with time of its own.
func (c *stepCase) renew(d certpush.Device) (certpush.Certificate, error) {
	return c.renewFor(c.ctx, d, nil, nil)
}

// renewFor renews until ctx ends or the time of one run is up. A run that
// doesn't heed that is given up, with errStuck: nothing can stop it, so its
// connections are closed with the mocked device's, and the case ends. wrap
// makes the context that the provider gets, from the limited one.
func (c *stepCase) renewFor(ctx context.Context, d certpush.Device, change func(certpush.Certificate) certpush.Certificate, wrap func(context.Context) context.Context) (certpush.Certificate, error) {
	return c.bounded(ctx, func(ctx context.Context) (certpush.Certificate, error) {
		if wrap != nil {
			ctx = wrap(ctx)
		}
		return renewCtx(ctx, d, c.issue, change)
	})
}

// over is an error once the time of all the cases is up.
func (c *stepCase) over() error {
	if err := c.ctx.Err(); err != nil {
		return fmt.Errorf("the case was stopped: %w", err)
	}
	return nil
}

// bounded calls run with a context that ends with the case or with the time of
// one run, and not at all when the case is over. The end of run, with closing
// the mocked device when that is needed, takes no longer than grace after that.
func (c *stepCase) bounded(ctx context.Context, run func(context.Context) (certpush.Certificate, error)) (certpush.Certificate, error) {
	type result struct {
		cert certpush.Certificate
		err  error
	}
	limit, grace := cmp.Or(c.s.run, stepRun), cmp.Or(c.s.grace, stepGrace)
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return certpush.Certificate{}, err
	}
	end := make(chan result, 1)
	go func() {
		cert, err := run(ctx)
		end <- result{cert, err}
	}()
	select {
	case r := <-end:
		return r.cert, r.err
	case <-ctx.Done():
	}
	late := time.NewTimer(grace / 2)
	defer late.Stop()
	select {
	case r := <-end:
		return r.cert, r.err
	case <-late.C:
	}
	c.stuck.Store(true)
	c.close()
	return certpush.Certificate{}, errStuck
}

// close closes the mocked device, and waits for that no longer than half of
// grace.
func (c *stepCase) close() {
	if c.e == nil {
		return
	}
	e, done := c.e, make(chan struct{})
	go func() {
		defer close(done)
		_ = e.Close()
	}()
	select {
	case <-done:
	case <-time.After(cmp.Or(c.s.grace, stepGrace) / 2):
	}
}

// restart restarts the mocked device, unless the case is over.
func (c *stepCase) restart() { _ = c.e.RestartWithin(c.ctx) }

func (c *stepCase) title() string {
	if c.with != "" {
		return fmt.Sprintf("%s, with %s", c.how, c.with)
	}
	return string(c.how)
}

// Run runs the cases, several at a time: most of a run is waiting.
func (s Steps) Run(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if end, ok := t.Deadline(); ok { // with time left to say what was wrong
		ctx, cancel = context.WithDeadline(ctx, end.Add(-time.Until(end)/20-2*stepGrace))
		defer cancel()
	}
	cases, err := s.cases(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.title(), func(t *testing.T) {
			for _, k := range c.known {
				t.Log("open bug: " + k)
			}
			for _, w := range c.wrong {
				t.Error(w)
			}
			if c.stopped != nil {
				t.Error(c.stopped)
			}
		})
	}
	for _, b := range s.hidden(cases) {
		t.Errorf("this bug doesn't show any more, so take it out of Bugs: %s, %s (%s)", b.Step, b.Wrong, b.Why)
	}
}

// hidden returns the bugs that none of the cases showed.
func (s Steps) hidden(cases []*stepCase) []StepBug {
	return slices.DeleteFunc(slices.Clone(s.Bugs), func(b StepBug) bool {
		return slices.ContainsFunc(cases, func(c *stepCase) bool { return slices.Contains(c.shown, b) })
	})
}

// cases runs all the cases and returns them with what was wrong. Once ctx ends
// no case and no step begins any more, and every case says so.
func (s Steps) cases(ctx context.Context) ([]*stepCase, error) {
	e, err := s.start()
	if err != nil {
		return nil, err
	}
	hows := append(e.StepFaults(), between)
	_ = e.Close()
	var cases []*stepCase
	for _, with := range append([]string{""}, s.With...) {
		for _, how := range hows {
			if with == "" || how != fakedev.Meanwhile && how != fakedev.PowerCut && how != fakedev.Restarted {
				cases = append(cases, &stepCase{ctx: ctx, s: s, how: how, with: with})
			}
		}
	}
	room := make(chan struct{}, 2*runtime.GOMAXPROCS(0))
	var all sync.WaitGroup
	for _, c := range cases {
		all.Go(func() {
			select {
			case room <- struct{}{}:
			case <-ctx.Done():
				c.stopped = c.over()
				return
			}
			defer func() { <-room }()
			c.stopped = c.run()
			if !c.stuck.Load() { // and closed already
				c.close()
			}
		})
	}
	all.Wait()
	return cases, nil
}

func (s Steps) start() (*fakedev.Fake, error) {
	o := s.Options
	o.Trust = append(slices.Clone(o.Trust), testcert.CSRCA()...)
	if o.RestartTime == 0 {
		o.RestartTime = 20 * time.Millisecond
	}
	return fakedev.Start(s.Name, o)
}

// settings is held while the environment has one mocked device's settings.
var settings sync.Mutex

// device builds the device with the settings of c's mocked device alone.
func (c *stepCase) device() (certpush.Device, error) {
	settings.Lock()
	defer settings.Unlock()
	for _, kv := range os.Environ() {
		if k, v, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "CERTPUSH_") {
			if err := os.Unsetenv(k); err != nil {
				return nil, err
			}
			defer os.Setenv(k, v)
		}
	}
	for _, kv := range c.e.Env() {
		k, v, _ := strings.Cut(kv, "=")
		if err := os.Setenv(k, v); err != nil {
			return nil, err
		}
		defer os.Unsetenv(k) // before the old value comes back
	}
	return c.s.Build()
}

// served returns the certificate in use once the mocked device is done.
func (c *stepCase) served(d certpush.Device) (*x509.Certificate, error) {
	if err := c.e.SettleWithin(c.ctx); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
	defer cancel()
	for {
		leaf, err := certpush.Served(ctx, d.Address(), Domain)
		if err == nil || ctx.Err() != nil {
			return leaf, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// run spoils the first step, then the second, until a renewal is over before
// the one it waits for.
func (c *stepCase) run() error {
	var old certpush.Certificate
	for n := 1; ; n++ {
		if most := cmp.Or(c.s.most, stepMost); n > most {
			return fmt.Errorf("a renewal has more than %d steps", most)
		}
		if err := c.over(); err != nil {
			return err
		}
		if c.e == nil { // the first, or after a failure: a healthy device
			e, err := c.s.start()
			if err != nil {
				return err
			}
			c.e = e
			d, err := c.device()
			if err != nil {
				return err
			}
			if old, err = c.renew(d); err != nil {
				return fmt.Errorf("the first install: %s", c.text(err, old))
			}
			if got, err := c.served(d); err != nil || !is(got, old) {
				return errors.Join(c.over(), errors.New("the first install reports success, but its certificate isn't served"))
			}
			// What comes later can only be told from a start that lasts.
			c.restart()
			if got, err := c.served(d); err != nil || !is(got, old) {
				return errors.Join(c.over(), errors.New("the first install's certificate isn't served any more after a restart"))
			}
		}
		step, problems, now, err := c.spoil(n, old)
		if err == nil {
			err = c.over()
		}
		if err != nil { // and what was wrong before it
			return errors.Join(err, problemsError(problems))
		}
		if step == "" {
			if n == 1 && (c.how != between || c.with == "" && !c.s.OwnContext) {
				return errors.New("the renewal has no step at all")
			}
			if len(problems) > 0 {
				return fmt.Errorf("a run with no step spoiled: %w", problemsError(problems))
			}
			return nil
		}
		old = now
		if len(problems) == 0 {
			continue
		}
		name := string(c.how) + " " + step
		if c.with != "" {
			name = "with " + c.with + ", " + name
		}
		for _, p := range problems {
			text := fmt.Sprintf("step %d, %s: %s", n, name, p)
			i := slices.IndexFunc(c.s.Bugs, func(b StepBug) bool { return b.Wrong == p.what && strings.HasPrefix(name, b.Step) })
			if i < 0 {
				c.wrong = append(c.wrong, text)
				continue
			}
			c.known = append(c.known, text+" ("+c.s.Bugs[i].Why+")")
			c.shown = append(c.shown, c.s.Bugs[i])
		}
		c.close()
		c.e = nil
	}
}

// text is err for a test's output, without secrets.
func (c *stepCase) text(err error, certs ...certpush.Certificate) string {
	var keys [][]byte
	for _, cert := range certs {
		keys = append(keys, cert.KeyPEM)
	}
	return shown(err, secretSettings(c.e.Env()), keys...)
}

// spoil renews with the n-th step spoiled, says what was wrong in the end,
// and runs it again. step is "" when the renewal was over before the step.
func (c *stepCase) spoil(n int, old certpush.Certificate) (step string, problems []stepProblem, now certpush.Certificate, err error) {
	// What is seen once the case is over proves nothing.
	wrong := func(what StepWrong, detail string) {
		if what == wrongSecret || c.over() == nil {
			problems = append(problems, stepProblem{what, detail})
		}
	}
	// private checks what an error of any of the runs tells.
	private := func(run string, err error, certs ...certpush.Certificate) {
		if err == nil {
			return
		}
		var keys [][]byte
		for _, cert := range certs {
			keys = append(keys, cert.KeyPEM)
		}
		for _, what := range leaks(err.Error(), secretSettings(c.e.Env()), keys) {
			wrong(wrongSecret, run+" tells "+what)
		}
	}
	fatal := func(err error) (string, []stepProblem, certpush.Certificate, error) { return "", problems, old, err }
	e := c.e
	d, err := c.device()
	if err != nil {
		return fatal(err)
	}
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	var other certpush.Certificate // the other run's
	var otherErr error
	otherDone := make(chan struct{})
	do := cancel
	if c.how == fakedev.Meanwhile {
		second, err := c.device()
		if err != nil {
			return fatal(err)
		}
		do = func() {
			defer close(otherDone)
			other, otherErr = c.renew(second)
		}
	}
	var half certpush.Certificate // the half-done run's
	change := func(c certpush.Certificate) certpush.Certificate { return c }
	if c.s.After != "" {
		first, err := c.device()
		if err != nil {
			return fatal(err)
		}
		e.SpoilStepAt(c.s.After, fakedev.LostAfter)
		var halfErr error
		half, halfErr = c.renew(first)
		private("the run that is cut off", halfErr, half, old)
		if e.Spoiled() == "" {
			return fatal(fmt.Errorf("no step begins with %q", c.s.After))
		}
		if got, serr := c.served(first); serr != nil || !is(got, old) {
			return fatal(fmt.Errorf("the run that is cut off changes the certificate in use: %s", c.text(halfErr, half)))
		}
		change = func(certpush.Certificate) certpush.Certificate { return half }
	}
	if c.with != "" {
		if err := e.SetFaults(c.with); err != nil {
			return fatal(err)
		}
	}
	var late atomic.Pointer[lateCancel]
	var wrap func(context.Context) context.Context
	if c.how == between {
		wrap = func(ctx context.Context) context.Context {
			late.Store(newLateCancel(ctx, n))
			return late.Load()
		}
		e.SpoilStep(0, "", nil)
	} else {
		e.SpoilStep(n, c.how, do)
	}
	before := len(e.Uses(d.Address()))
	began := time.Now()
	cert, runErr := c.renewFor(ctx, d, change, wrap)
	took := time.Since(began)
	step = e.Spoiled()
	e.SpoilStep(0, "", nil)
	if c.how == fakedev.Meanwhile && step != "" {
		// On a slow machine this run can give up before the other one is
		// over, which has a limit of its own.
		<-otherDone
	}
	if l := late.Load(); l != nil && l.cancelled() {
		step = "two steps"
	}
	if c.stuck.Load() {
		return fatal(fmt.Errorf("%s %s: %w", c.how, step, errStuck))
	}
	if err := errors.Join(e.SetFaults(), e.Missed()); err != nil {
		return fatal(err)
	}
	private("the run", runErr, cert, old, other)
	private("the other run", otherErr, other, cert, old)
	if err := c.over(); err != nil {
		return fatal(err)
	}
	got, err := c.served(d)
	if err != nil {
		wrong(wrongNothing, c.text(runErr, cert))
		return step, problems, old, nil
	}
	isNew := len(cert.CertPEM) > 0 && is(got, cert)
	// The other run meets a device in the middle of a change, or one that
	// restarts, so it may fail. What it says has to be true all the same.
	isOther := len(other.CertPEM) > 0 && is(got, other)
	replaced := isOther && (otherErr == nil || !definite(otherErr))
	if isOther && !replaced {
		wrong(wrongOther, c.text(otherErr, other))
	}
	uses := e.Uses(d.Address())[before:]
	if c.how == fakedev.Meanwhile && step != "" && otherErr == nil && lastUse(uses, other) < 0 {
		wrong(wrongOtherLies, "")
	} else if replaced || len(other.CertPEM) > 0 && otherErr == nil {
		old = other // what was there when this run went on
	}
	// Another run can only undo a success that was there before it.
	overtaken := replaced && follows(uses, cert, other)
	switch {
	case runErr == nil && !isNew && !overtaken:
		wrong(WrongSuccess, "")
	case runErr != nil && definite(runErr) && isNew:
		wrong(WrongDefinite, c.text(runErr, cert))
	case runErr != nil && !isNew && !is(got, old):
		wrong(WrongThird, c.text(runErr, cert))
	}
	if c.how == fakedev.Meanwhile {
		// No run comes after the two: what they left has to last. Only when
		// this run doesn't know how it ended can it have been cut off before
		// it saved what is in use, and then the other run's comes back.
		c.restart()
		after, err := c.served(d)
		unsaved := err == nil && isNew && runErr != nil && !definite(runErr) && is(after, old)
		if err != nil || !after.Equal(got) && !unsaved {
			wrong(wrongRestart, c.text(runErr, cert))
		}
	}
	if took > cmp.Or(c.s.run, stepRun)*3/4 {
		wrong(wrongSlow, took.Round(time.Second).String())
	}
	if step == "" && c.with == "" {
		if runErr != nil {
			wrong(wrongFails, c.text(runErr, cert))
		}
		c.restart()
		if after, err := c.served(d); err != nil || !after.Equal(got) {
			wrong(wrongRestart, "")
		}
		return "", problems, cert, c.over()
	}
	again := func() error {
		d, err := c.device()
		if err != nil {
			return err
		}
		if _, ok := d.(certpush.CSRDevice); ok || len(cert.CertPEM) == 0 {
			cert, err = c.renew(d)
		} else {
			_, err = c.bounded(c.ctx, func(ctx context.Context) (certpush.Certificate, error) { return cert, InstallCtx(ctx, d, cert) })
		}
		private("the next run", err, cert, old, other)
		return err
	}
	err = again()
	if err != nil && definite(err) && e.AsksRecovery(err) {
		if still, serr := c.served(d); serr != nil || !still.Equal(got) {
			wrong(wrongRefusal, c.text(err, cert))
		}
		if err := e.RecoverWithin(c.ctx); err != nil {
			return fatal(err)
		}
		err = again() // the operator did what the error asks for
	}
	if c.stuck.Load() {
		return fatal(fmt.Errorf("the run after %s %s: %w", c.how, step, errStuck))
	}
	if err := c.over(); err != nil {
		return fatal(err)
	}
	if err != nil {
		wrong(wrongNext, c.text(err, cert))
		return step, problems, cert, nil
	}
	if got, err := c.served(d); err != nil || !is(got, cert) {
		wrong(wrongNextLies, "")
		return step, problems, cert, nil
	}
	c.restart()
	if got, err := c.served(d); err != nil || !is(got, cert) {
		what := "another one"
		switch {
		case err != nil:
			what = "nothing"
		case is(got, old):
			what = "the one before"
		}
		wrong(wrongNextStays, fmt.Sprintf("%s is; the run before: %s", what, c.text(runErr, cert)))
	}
	return step, problems, cert, nil
}

// follows says whether b came into use after a did. uses are the leaf
// certificates that came into use, in order.
func follows(uses [][]byte, a, b certpush.Certificate) bool {
	first := lastUse(uses, a)
	return first >= 0 && lastUse(uses, b) > first
}

// lastUse is where c came into use the last time, or -1.
func lastUse(uses [][]byte, c certpush.Certificate) int {
	leaf, _ := pem.Decode(c.CertPEM)
	if leaf == nil {
		return -1
	}
	for i := len(uses) - 1; i >= 0; i-- {
		if bytes.Equal(uses[i], leaf.Bytes) {
			return i
		}
	}
	return -1
}
