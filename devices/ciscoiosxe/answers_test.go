package ciscoiosxe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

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
	refused := phaseFailure(t.Context(), "fixture", ciscocli.ErrCLI, true, false)
	var marked interface{ DeviceRefused() }
	if !errors.As(refused, &marked) || devmsg.Safe(refused) != refused.Error() {
		t.Errorf("a refusal became %v", refused)
	}
	if err := phaseFailure(t.Context(), "fixture", io.EOF, true, false); !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Errorf("a change without an answer became %v", err)
	}
	if err := phaseFailure(t.Context(), "fixture", io.EOF, false, false); errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Errorf("a read without an answer became %v", err)
	}
	// Once a mutation completed, either a refusal or a missing response
	// leaves the overall outcome unknown, including a subsequent read.
	for _, mutation := range []bool{true, false} {
		for _, cause := range []error{ciscocli.ErrCLI, io.EOF} {
			err := phaseFailure(t.Context(), "fixture", cause, mutation, true)
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &marked) {
				t.Errorf("failure after a completed mutation became %v", err)
			}
		}
	}
}

func TestLoginCheck(t *testing.T) {
	srv := sshxtest.Start(t)
	for password, ok := range map[string]bool{"pw": true, "fixture-wrong": false} {
		d, err := New(Config{SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: password, InsecureHostKey: true}})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CheckLogin(t.Context()); (err == nil) != ok || err != nil && (!strings.HasPrefix(err.Error(), "ciscoiosxe: ") || strings.Contains(err.Error(), password)) {
			t.Errorf("let in should be %t: %v", ok, err)
		}
	}
	if len(srv.Lines()) != 0 {
		t.Errorf("typed %v", srv.Lines())
	}
}

// The connection drops while the web server is off. However the second
// connection fails, the outcome stays open and nothing is saved.
func TestTurningItBackOnFails(t *testing.T) {
	const off = "HTTP secure server status: Disabled\nHTTP secure server trustpoint: " + newTP
	for name, c := range map[string]struct {
		cmd    string // the command of the second connection that fails
		answer string
	}{
		"no session":               {"", ""},
		"status isn't answered":    {"show ip http server secure status", "\x00close"},
		"turning on is refused":    {"ip http secure-server", "% Error: fixture"},
		"turning on is cut off":    {"ip http secure-server", "\x00close"},
		"no configuration mode":    {"configure terminal", "% Error: fixture"},
		"still off after the turn": {"end", "\x00close"},
	} {
		t.Run(name, func(t *testing.T) {
			x := newIOS(t)
			x.addTP("old", true)
			x.secureTP = "old"
			base := x.srv.OnLine
			var dropped atomic.Bool
			x.srv.Refuse = func(string) bool { return c.cmd == "" && dropped.Load() }
			x.srv.OnLine = func(l string) string {
				if l == "no ip http secure-server" && dropped.CompareAndSwap(false, true) {
					_ = base(l)
					return "\x00close"
				}
				if dropped.Load() && l == c.cmd {
					return c.answer
				}
				if dropped.Load() && l == "show ip http server secure status" {
					return off
				}
				return base(l)
			}
			err := dev(t, x, nil).Install(t.Context(), certificate(t))
			if !dropped.Load() || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "may be off now") || x.sent("write memory") {
				t.Errorf("got %v", err)
			}
		})
	}
	// The second look at the status is the one that isn't answered.
	x := newIOS(t)
	x.addTP("old", true)
	x.secureTP = "old"
	base := x.srv.OnLine
	var dropped atomic.Bool
	var looks atomic.Int32
	x.srv.OnLine = func(l string) string {
		out := base(l)
		if l == "no ip http secure-server" {
			dropped.Store(true)
			return "\x00close"
		}
		if dropped.Load() && l == "show ip http server secure status" && looks.Add(1) == 2 {
			return "\x00close"
		}
		return out
	}
	if err := dev(t, x, nil).Install(t.Context(), certificate(t)); !errors.Is(err, certpush.ErrOutcomeUnknown) || looks.Load() != 2 || x.sent("write memory") {
		t.Errorf("after %d looks: %v", looks.Load(), err)
	}
}

// The commands were taken, but the way out of configuration mode wasn't
// answered.
func TestEndIsntAnswered(t *testing.T) {
	x := newIOS(t)
	x.addTP("old", true)
	x.secureTP = "old"
	base := x.srv.OnLine
	var bound atomic.Bool
	x.srv.OnLine = func(l string) string {
		out := base(l)
		if l == "ip http secure-server" {
			bound.Store(true)
		}
		if l == "end" && bound.Load() {
			return "\x00close"
		}
		return out
	}
	if err := dev(t, x, nil).Install(t.Context(), certificate(t)); !errors.Is(err, certpush.ErrOutcomeUnknown) || x.sent("write memory") {
		t.Errorf("got %v", err)
	}
}

func TestAnAddressItCantLookAt(t *testing.T) {
	leaf, err := certpush.LeafFromPEM(certificate(t).CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	d := dev(t, newIOS(t), func(c *Config) { c.HTTPSAddr = "no port" })
	if d.servesOther(t.Context(), leaf) || d.servedLeaf(t.Context(), leaf) != nil {
		t.Error("an address without a port says something about the certificate")
	}
}
