package ciscoasa

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/ciscocli"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// The errors of the SSH session keep their kind, and nothing else.
func TestCausesKeepTheirKind(t *testing.T) {
	const private = "private-host.example.test"
	timedOut := func(err error) bool {
		var n net.Error
		return errors.As(err, &n) && n.Timeout()
	}
	slow := &net.DNSError{Err: private, IsTimeout: true}
	for name, c := range map[string]struct {
		err  error
		kept func(error) bool
	}{
		"a timeout":                 {slow, timedOut},
		"one of several errors":     {errors.Join(errors.New(private), fmt.Errorf("%s: %w", private, slow)), timedOut},
		"a deadline":                {context.DeadlineExceeded, func(err error) bool { return errors.Is(err, context.DeadlineExceeded) }},
		"closed without a status":   {&ssh.ExitMissingError{}, func(err error) bool { var e *ssh.ExitMissingError; return errors.As(err, &e) }},
		"the connection was closed": {net.ErrClosed, func(err error) bool { return errors.Is(err, net.ErrClosed) }},
		"anything else":             {errors.New(private), func(err error) bool { return err != nil && !timedOut(err) }},
		"several, no timeout":       {errors.Join(errors.New(private), errors.New(private)), func(err error) bool { return !timedOut(err) }},
	} {
		err := safeCause(t.Context(), c.err)
		if !c.kept(err) || strings.Contains(err.Error(), private) {
			t.Errorf("%s became %v", name, err)
		}
	}
	if hasTimeout(nil) {
		t.Error("no error is a timeout")
	}
	refused := phaseFailure(t.Context(), "fixture", ciscocli.ErrCLI, true)
	var marked interface{ DeviceRefused() }
	if !errors.As(refused, &marked) || devmsg.Safe(refused) != refused.Error() {
		t.Errorf("a refusal became %v", refused)
	}
	if err := phaseFailure(t.Context(), "fixture", io.EOF, true); !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Errorf("a change without an answer became %v", err)
	}
	if err := phaseFailure(t.Context(), "fixture", io.EOF, false); errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Errorf("a read without an answer became %v", err)
	}
}

func TestLoginCheck(t *testing.T) {
	srv := sshxtest.Start(t)
	for password, ok := range map[string]bool{"pw": true, "fixture-wrong": false} {
		d, err := New(Config{SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: password, InsecureHostKey: true}})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CheckLogin(t.Context()); (err == nil) != ok || err != nil && (!strings.HasPrefix(err.Error(), "ciscoasa: ") || strings.Contains(err.Error(), password)) {
			t.Errorf("let in should be %t: %v", ok, err)
		}
	}
	if len(srv.Lines()) != 0 {
		t.Errorf("typed %v", srv.Lines())
	}
}

// Another user already has the session in configuration mode, or the login
// ends somewhere else: certpush types nothing there.
func TestLoginEndsInAnotherMode(t *testing.T) {
	a := newASA(t)
	a.addTP("old", true, "")
	a.srv.Prompt = "asa(config)# "
	err := dev(t, a, nil).Install(t.Context(), certificate(t))
	if !errors.Is(err, errUnexpectedMode) || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Errorf("got %v", err)
	}
	if a.sent("configure terminal") || a.sent("crypto ") || a.sent("ssl ") {
		t.Errorf("typed %v", a.srv.Lines())
	}
}

// Putting the entries back is itself a change of several commands. When one
// of them isn't answered, how it stands is open, and nothing is saved.
func TestPuttingBackIsCutOff(t *testing.T) {
	const old = "certpush-20270210-11111111"
	// The n-th of each command after the refusal.
	for _, cut := range []struct {
		cmd string
		n   int32
	}{{"end", 1}, {"configure terminal", 1}, {"end", 2}, {"show running-config ssl", 1}, {"configure terminal", 2}, {"end", 3}, {"show running-config ssl", 2}} {
		t.Run(fmt.Sprint(cut.cmd, " ", cut.n), func(t *testing.T) {
			a := newASA(t)
			a.addTP(old, true, "outside")
			base := a.srv.OnLine
			var refused, done atomic.Bool
			var seen atomic.Int32
			a.srv.OnLine = func(l string) string {
				if l == "ssl trust-point "+newTP+" inside" {
					refused.Store(true)
					return "ERROR: fixture"
				}
				if refused.Load() && l == cut.cmd && seen.Add(1) == cut.n {
					done.Store(true)
					return "\x00close"
				}
				return base(l)
			}
			err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside", "management", "inside"} }).Install(t.Context(), certificate(t))
			if !done.Load() {
				t.Fatalf("certpush doesn't send this one: %v", a.srv.Lines())
			}
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || a.sent("write memory") {
				t.Errorf("got %v", err)
			}
		})
	}
	cause := errors.New("fixture")
	if err := (&Device{}).undoBindings(t.Context(), nil, newTP, nil, nil, cause); err != cause {
		t.Errorf("nothing to put back: %v", err)
	}
}

// Without a configuration that certpush can read, the trustpoint of a
// refused import stays.
func TestRefusedImportWithAnUnreadableConfiguration(t *testing.T) {
	a := newASA(t)
	a.addTP("old", true, "")
	base := a.srv.OnLine
	var refused atomic.Bool
	a.srv.OnLine = func(l string) string {
		out := base(l)
		if l == "quit" {
			refused.Store(true)
			a.mu.Lock()
			delete(a.keys, newTP)
			a.tps[newTP] = nil
			a.mu.Unlock()
			return "ERROR: fixture"
		}
		if refused.Load() {
			switch l {
			case "show crypto ca certificates " + newTP:
				return ""
			case "show running-config":
				return out + "\r\nssl trust-point a b c d e f"
			}
		}
		return out
	}
	err := dev(t, a, nil).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || a.sent("no crypto ca trustpoint "+newTP) {
		t.Errorf("got %v", err)
	}
}

func TestSaveOutsideExecMode(t *testing.T) {
	for progressed, unknown := range map[bool]bool{false: false, true: true} {
		err := (&Device{}).save(t.Context(), &ciscocli.Session{Prompt: "asa(config)#"}, progressed)
		if !errors.Is(err, errUnexpectedMode) || errors.Is(err, certpush.ErrOutcomeUnknown) != unknown {
			t.Errorf("after a change %t: %v", progressed, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err = (&Device{}).save(ctx, nil, progressed)
		if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) != unknown {
			t.Errorf("cancelled after a change %t: %v", progressed, err)
		}
	}
}

func TestSettings(t *testing.T) {
	for name, c := range map[string]sshx.Config{"no host": {User: "u"}, "no user": {Host: "h"}} {
		if _, err := New(Config{SSH: c}); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	d, err := New(Config{SSH: sshx.Config{Host: "h", User: "u"}})
	if err != nil {
		t.Fatal(err)
	}
	if d.cfg.Timeout != 60*time.Second || d.cfg.NamePrefix != "certpush" || d.Name() != "ciscoasa" {
		t.Errorf("%s with %s and %q", d.Name(), d.cfg.Timeout, d.cfg.NamePrefix)
	}
	t.Setenv("CERTPUSH_CISCOASA_HOST", "asa.example.com")
	t.Setenv("CERTPUSH_CISCOASA_USER", "admin")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "KEY_FILE or CERTPUSH_CISCOASA_PASSWORD") {
		t.Errorf("no password or key: %v", err)
	}
	t.Setenv("CERTPUSH_CISCOASA_PASSWORD", "pw")
	t.Setenv("CERTPUSH_CISCOASA_TIMEOUT", "soon")
	if _, err := ConfigFromEnv(); err == nil {
		t.Error("a bad timeout is accepted")
	}
}
