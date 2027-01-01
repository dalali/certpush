package devtest

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// Steps spoils every single step of a renewal on a mocked device, one at a
// time and in every way that fakedev has: the connection drops before or
// after it, the device refuses it, something strange or half an answer comes
// back, the run is cancelled at it, or another run comes and goes before it.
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
	// Bugs are open bugs of the provider. A step's name, such as
	// "refused POST /login", that begins with a key isn't checked. With a
	// fault the name begins with "with <fault>, ".
	Bugs map[string]string
}

// between is a fault of this side: the run is cancelled at the n-th time that
// it, or something it uses, asks whether it still may go on. That is between
// two steps, where a cancellation from outside comes only by chance.
const between fakedev.StepFault = "cancelled between"

// lateCancel is a context that is cancelled when it is asked for the n-th time.
type lateCancel struct {
	context.Context
	mu   sync.Mutex
	left int
	done chan struct{}
}

func (c *lateCancel) Done() <-chan struct{} { return c.done }

func (c *lateCancel) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.left > 0 {
		if c.left--; c.left > 0 {
			return nil
		}
		close(c.done)
	}
	return context.Canceled
}

func (c *lateCancel) cancelled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.left == 0
}

// stepCase is one way to spoil the steps, on a mocked device of its own.
type stepCase struct {
	s    Steps
	how  fakedev.StepFault
	with string

	count   int // renewals so far
	e       *fakedev.Fake
	wrong   []string // what is wrong
	known   []string // and what is, for a bug that is known
	shown   []string // the known bugs that showed
	stopped error    // why it couldn't go on
}

// issue makes the next renewal's certificate.
func (c *stepCase) issue() certpush.Certificate {
	c.count++
	if c.s.ECDSA || c.s.SwitchKeys && c.count%2 == 1 {
		return Issue(false)
	}
	return issued(testcert.RequestAgain(c.count, Domain, "localhost"))
}

func (c *stepCase) renew(d certpush.Device) (certpush.Certificate, error) {
	return renewCtx(context.Background(), d, c.issue, nil)
}

func (c *stepCase) title() string {
	if c.with != "" {
		return fmt.Sprintf("%s, with %s", c.how, c.with)
	}
	return string(c.how)
}

// Run runs the cases, several at a time: most of a run is waiting.
func (s Steps) Run(t *testing.T) {
	e, err := s.start()
	if err != nil {
		t.Fatal(err)
	}
	hows := append(e.StepFaults(), between)
	_ = e.Close()
	var cases []*stepCase
	for _, with := range append([]string{""}, s.With...) {
		for _, how := range hows {
			if with == "" || how != fakedev.Meanwhile {
				cases = append(cases, &stepCase{s: s, how: how, with: with})
			}
		}
	}
	room := make(chan struct{}, 4*runtime.GOMAXPROCS(0))
	var all sync.WaitGroup
	for _, c := range cases {
		all.Go(func() {
			room <- struct{}{}
			defer func() { <-room }()
			c.stopped = c.run()
			if c.e != nil {
				_ = c.e.Close()
			}
		})
	}
	all.Wait()
	var shown []string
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
		shown = append(shown, c.shown...)
	}
	for _, why := range s.Bugs {
		if !slices.Contains(shown, why) {
			t.Errorf("no step shows this bug any more, so take it out of Bugs: %s", why)
		}
	}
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
	c.e.Settle()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
			if _, err := c.served(d); err != nil {
				return err
			}
		}
		step, problems, now, err := c.spoil(n, old)
		if err != nil {
			return err
		}
		if step == "" {
			if n == 1 && c.how != between { // that one may have a context of its own
				return errors.New("the renewal has no step at all")
			}
			if len(problems) > 0 {
				return fmt.Errorf("a run with no step spoiled: %s", strings.Join(problems, "; "))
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
		bug := ""
		for k, why := range c.s.Bugs {
			if strings.HasPrefix(name, k) {
				bug = why
			}
		}
		for _, p := range problems {
			p = fmt.Sprintf("step %d, %s: %s", n, name, p)
			if bug == "" {
				c.wrong = append(c.wrong, p)
				continue
			}
			c.known = append(c.known, p+" ("+bug+")")
			c.shown = append(c.shown, bug)
		}
		_ = c.e.Close()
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
func (c *stepCase) spoil(n int, old certpush.Certificate) (step string, problems []string, now certpush.Certificate, err error) {
	wrong := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	e := c.e
	d, err := c.device()
	if err != nil {
		return "", nil, old, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var other certpush.Certificate // the other run's
	var otherErr error
	otherDone := make(chan struct{})
	do := cancel
	if c.how == fakedev.Meanwhile {
		second, err := c.device()
		if err != nil {
			return "", nil, old, err
		}
		do = func() {
			defer close(otherDone)
			other, otherErr = c.renew(second)
		}
	}
	change := func(c certpush.Certificate) certpush.Certificate { return c }
	if c.s.After != "" {
		first, err := c.device()
		if err != nil {
			return "", nil, old, err
		}
		e.SpoilStepAt(c.s.After, fakedev.LostAfter)
		half, err := c.renew(first)
		if e.Spoiled() == "" {
			return "", nil, old, fmt.Errorf("no step begins with %q", c.s.After)
		}
		if got, serr := c.served(first); serr != nil || !is(got, old) {
			return "", nil, old, fmt.Errorf("the run that is cut off changes the certificate in use: %s", c.text(err, half))
		}
		change = func(certpush.Certificate) certpush.Certificate { return half }
	}
	if c.with != "" {
		if err := e.SetFaults(c.with); err != nil {
			return "", nil, old, err
		}
	}
	late := &lateCancel{Context: ctx, left: n, done: make(chan struct{})}
	if c.how == between {
		ctx = late
		e.SpoilStep(0, "", nil)
	} else {
		e.SpoilStep(n, c.how, do)
	}
	began := time.Now()
	cert, runErr := renewCtx(ctx, d, c.issue, change)
	took := time.Since(began)
	step = e.Spoiled()
	e.SpoilStep(0, "", nil)
	if c.how == fakedev.Meanwhile && step != "" {
		// On a slow machine this run can give up before the other one is over.
		<-otherDone
	}
	if c.how == between && late.cancelled() {
		step = "two steps"
	}
	if err := errors.Join(e.SetFaults(), e.Missed()); err != nil {
		return "", nil, old, err
	}
	got, err := c.served(d)
	if err != nil {
		wrong("nothing is served after: %s", c.text(runErr, cert))
		return step, problems, old, nil
	}
	isNew := len(cert.CertPEM) > 0 && is(got, cert)
	if len(other.CertPEM) > 0 {
		// The other run meets a device in the middle of a change, or one that
		// restarts, so it may fail. What it says has to be true all the same.
		switch {
		case otherErr == nil || !definite(otherErr) && is(got, other):
			old = other // what was there when this run went on
		case is(got, other):
			wrong("the other run reports a definite failure, but its certificate is served: %s", c.text(otherErr, other))
		}
	}
	if runErr == nil && !isNew && (c.how != fakedev.Meanwhile || !is(got, old)) {
		wrong("success was reported, but the new certificate isn't served")
	}
	if c.how == fakedev.Meanwhile {
		// No run comes after the two: what they left has to last.
		e.Restart()
		if after, err := c.served(d); err != nil || !after.Equal(got) && !is(after, old) && !is(after, cert) {
			wrong("after a restart neither run's certificate is served")
		}
	}
	if runErr != nil {
		for _, what := range leaks(runErr.Error(), secretSettings(e.Env()), [][]byte{cert.KeyPEM}) {
			wrong("the error tells %s", what)
		}
		if definite(runErr) && isNew {
			wrong("a definite failure was reported, but the new certificate is served: %s", c.text(runErr, cert))
		}
		if !isNew && !is(got, old) {
			wrong("neither the old nor the new certificate is served after: %s", c.text(runErr, cert))
		}
	}
	if took > 15*time.Second {
		wrong("the run took %s", took.Round(time.Second))
	}
	if step == "" && c.with == "" {
		if runErr != nil {
			wrong("the run fails: %s", c.text(runErr, cert))
		}
		return "", problems, cert, nil
	}
	again := func() error {
		d, err := c.device()
		if err != nil {
			return err
		}
		if _, ok := d.(certpush.CSRDevice); ok || len(cert.CertPEM) == 0 {
			cert, err = c.renew(d)
			return err
		}
		return Install(d, cert)
	}
	err = again()
	if err != nil && definite(err) && e.AsksRecovery(err) {
		if still, serr := c.served(d); serr != nil || !still.Equal(got) {
			wrong("the next run refuses to go on, and the certificate in use is another one after that")
		}
		e.Recover()
		err = again() // the operator did what the error asks for
	}
	if err != nil {
		wrong("the next run fails: %s", c.text(err, cert))
		return step, problems, cert, nil
	}
	if got, err := c.served(d); err != nil || !is(got, cert) {
		wrong("the next run reports success, but its certificate isn't served")
		return step, problems, cert, nil
	}
	e.Restart()
	if got, err := c.served(d); err != nil || !is(got, cert) {
		wrong("the next run's certificate isn't served any more after a restart")
	}
	return step, problems, cert, nil
}
