package fakedev

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// onlyWithUnread skips a test about bytes that lie in the socket, where unread
// can't see them.
func onlyWithUnread(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("unread bytes are seen on Linux only")
	}
}

// A client that sends a request and leaves at once is over before the device
// has read it. Settle waits for what the request does.
func TestSettleSeesALateRequest(t *testing.T) {
	onlyWithUnread(t)
	e, err := Start("jetkvm", Options{RestartTime: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	var done atomic.Int32
	e.web.handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { done.Add(1) })
	e.Restart() // with this handler
	for i := range int32(300) {
		// Without the tickets of TLS 1.3, which nobody here would read.
		c, err := tls.Dial("tcp", e.Addr(), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}) //nolint:gosec // a fake
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, "PUT / HTTP/1.1\r\nHost: fake\r\nContent-Length: 0\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		e.Settle()
		if n := done.Load(); n != i+1 {
			t.Fatalf("after Settle %d of %d requests are done", n, i+1)
		}
	}
}

// countingShell takes every line, slowly.
type countingShell struct{ lines *atomic.Int32 }

func (countingShell) prompt() string { return "fake#" }
func (countingShell) refuse() string { return "no" }
func (s countingShell) line(string) (string, error) {
	time.Sleep(time.Millisecond)
	s.lines.Add(1)
	return "", nil
}

// The same for the lines that a client typed on a command line.
func TestSettleSeesLateCommands(t *testing.T) {
	onlyWithUnread(t)
	e, err := Start("jetkvm", Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	var lines atomic.Int32
	addr, err := e.serveShell(func() shell { return countingShell{&lines} })
	if err != nil {
		t.Fatal(err)
	}
	for i := range int32(30) {
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: sshUser, Auth: []ssh.AuthMethod{ssh.Password(sshPassword)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}) //nolint:gosec // a fake
		if err != nil {
			t.Fatal(err)
		}
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		in, err := s.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Shell(); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(in, strings.Repeat("a line\r", 10)); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		e.Settle()
		if n := lines.Load(); n != 10*(i+1) {
			t.Fatalf("after Settle %d of %d lines are done", n, 10*(i+1))
		}
	}
}

// A connection that is open and quiet is no reason to wait.
func TestSettleLeavesOpenConnectionsAlone(t *testing.T) {
	e, err := Start("ciscoasa", Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // a fake
	defer client.CloseIdleConnections()
	resp, err := client.Get(e.URL())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	c, err := ssh.Dial("tcp", e.model.(*asa).ssh, &ssh.ClientConfig{User: sshUser, Auth: []ssh.AuthMethod{ssh.Password(sshPassword)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}) //nolint:gosec // a fake
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	began := time.Now()
	e.Settle()
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("that took %s", took)
	}
}

// A request that has only begun is waited for until it is answered, on a new
// connection and on one that had an answer before. A connection on which
// nothing was asked, or everything answered, isn't. This needs no look at the
// socket: the server has read what there is.
func TestSettleSeesHalfARequest(t *testing.T) {
	e, err := Start("jetkvm", Options{RestartTime: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	var done atomic.Int32
	e.web.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(5 * time.Millisecond)
		done.Add(1)
	})
	e.Restart()                                                                // with this handler
	c, err := tls.Dial("tcp", e.Addr(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // a fake
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	in := bufio.NewReader(c)
	quiet := func(when string) {
		t.Helper()
		began := time.Now()
		e.Settle()
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("%s: that took %s", when, took)
		}
	}
	for i := range int32(3) {
		quiet("nothing is asked")
		if _, err := io.WriteString(c, "PUT / HTTP/1.1\r\nHost: fake\r\n"); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(10 * time.Second); !asked(e.web); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the server doesn't read the first half")
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		err := e.SettleWithin(ctx)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || done.Load() != i {
			t.Fatalf("with half of request %d: %v, %d done", i+1, err, done.Load())
		}
		if _, err := io.WriteString(c, "Content-Length: 0\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		e.Settle()
		if n := done.Load(); n != i+1 {
			t.Fatalf("after Settle %d of %d requests are done", n, i+1)
		}
		resp, err := http.ReadResponse(in, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	quiet("all is answered")
}

// asked tells whether a request has begun on a connection of w.
func asked(w *webServer) bool {
	w.in.mu.Lock()
	defer w.in.mu.Unlock()
	for c := range w.in.open {
		if c.asked.Load() {
			return true
		}
	}
	return false
}
