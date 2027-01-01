package fakedev

import (
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A client that sends a request and leaves at once is over before the device
// has read it. Settle waits for what the request does.
func TestSettleSeesALateRequest(t *testing.T) {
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
