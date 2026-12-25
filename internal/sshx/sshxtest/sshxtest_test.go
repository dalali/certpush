package sshxtest

import (
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A connection the test still holds when it ends is closed by the server's
// cleanup, not only the listener.
func TestCleanupClosesHeldConnections(t *testing.T) {
	var held *ssh.Client
	var addr string
	t.Run("holds a connection", func(t *testing.T) {
		srv := Start(t)
		addr = srv.Addr
		nc, err := net.Dial("tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		c, chans, reqs, err := ssh.NewClientConn(nc, srv.Addr, &ssh.ClientConfig{
			User: "admin", Auth: []ssh.AuthMethod{ssh.Password("pw")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // the test's own server
			Timeout:         5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		held = ssh.NewClient(c, chans, reqs)
	})
	if held == nil {
		t.Fatal("no connection was made")
	}
	defer held.Close()
	ended := make(chan struct{})
	go func() {
		_ = held.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection is still open after the test that made it ended")
	}
	if nc, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		nc.Close()
		t.Fatal("the listener is still open")
	}
}
