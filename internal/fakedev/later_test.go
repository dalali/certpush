package fakedev

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A change counts from the moment it is scheduled: Settle returns after it
// was made, and after the restart it asked for.
func TestSettleWaitsForScheduledChanges(t *testing.T) {
	e, err := Start("pfsense", Options{RestartTime: 30 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	cert, err := factoryCert("next")
	if err != nil {
		t.Fatal(err)
	}
	e.later.after(80*time.Millisecond, func() { e.web.serve(cert) })
	e.Settle()
	if got := *e.web.certs.Load(); string(got[0].Certificate[0]) != string(cert.Certificate[0]) {
		t.Fatal("Settle returned before the scheduled restart")
	}
	if e.busy() {
		t.Fatal("still busy after Settle")
	}
}

func TestSettleSaysWhenItGivesUp(t *testing.T) {
	old := settleWait
	settleWait = 30 * time.Millisecond
	defer func() { settleWait = old }()
	var log lockedBuffer
	e, err := Start("pfsense", Options{Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.later.after(time.Hour, func() {})
	e.Settle()
	if !strings.Contains(log.String(), "still changing or restarting") {
		t.Fatalf("the log doesn't say it: %q", log.String())
	}
}

func TestCloseStopsScheduledChanges(t *testing.T) {
	e, err := Start("pfsense", Options{})
	if err != nil {
		t.Fatal(err)
	}
	var ran atomic.Bool
	started, release := make(chan struct{}), make(chan struct{})
	var finished atomic.Bool
	e.later.after(0, func() { close(started); <-release; finished.Store(true) })
	e.later.after(50*time.Millisecond, func() { ran.Store(true) })
	<-started
	time.AfterFunc(20*time.Millisecond, func() { close(release) })
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if !finished.Load() {
		t.Fatal("Close returned while a change was being made")
	}
	e.later.after(0, func() { ran.Store(true) })
	time.Sleep(100 * time.Millisecond)
	if ran.Load() {
		t.Fatal("a change was made after Close")
	}
}

func TestStopTakesAChangeBack(t *testing.T) {
	var l later
	var ran atomic.Bool
	stop := l.after(30*time.Millisecond, func() { ran.Store(true) })
	stop()
	stop()
	if l.busy() {
		t.Fatal("still counted")
	}
	time.Sleep(60 * time.Millisecond)
	if ran.Load() {
		t.Fatal("ran after stop")
	}
}

// Close ends the SSH sessions that are open, so their clients see it at
// once and nothing runs on.
func TestCloseEndsSSHSessions(t *testing.T) {
	e, err := Start("ciscoasa", Options{})
	if err != nil {
		t.Fatal(err)
	}
	var addr string
	for _, kv := range e.Env() {
		if v, ok := strings.CutPrefix(kv, "CERTPUSH_CISCOASA_HOST="); ok {
			addr = v
		}
	}
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: sshUser, Auth: []ssh.AuthMethod{ssh.Password(sshPassword)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- s.Wait() }()
	start := time.Now()
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v", d)
	}
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the session is still open after Close")
	}
}
