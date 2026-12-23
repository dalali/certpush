package sshx

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

func TestSCPRoundTripAndRun(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) { return "ran " + cmd, 0 }
	c, err := Dial(context.Background(), Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := SCPUpload(c, "a.pem", []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := SCPDownload(c, "a.pem")
	if err != nil || string(got) != "hello\n" {
		t.Fatalf("download %q %v", got, err)
	}
	if _, err := SCPDownload(c, "missing"); err == nil {
		t.Fatal("expected error for missing file")
	}
	out, err := Run(c, "echo x", nil)
	if err != nil || out != "ran echo x" {
		t.Fatalf("run %q %v", out, err)
	}
}

func TestShell(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.Prompt = "apc>"
	srv.OnLine = func(line string) string { return "E000: Success " + strings.ToUpper(line) }
	c, err := Dial(context.Background(), Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sh, err := OpenShell(c, "apc>", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	out, err := sh.Command("ssl", 5*time.Second)
	if err != nil || out != "E000: Success SSL" {
		t.Fatalf("%q %v", out, err)
	}
}

func TestBadPassword(t *testing.T) {
	srv := sshxtest.Start(t)
	if _, err := Dial(context.Background(), Config{Host: srv.Addr, User: "admin", Password: "no", InsecureHostKey: true}); err == nil {
		t.Fatal("expected auth failure")
	}
}

// Dial must not leave a goroutine behind for every connection when its
// context never ends.
func TestDialLeavesNothingRunningAfterClose(t *testing.T) {
	srv := sshxtest.Start(t)
	cfg := Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}
	warm, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	warm.Close()
	time.Sleep(50 * time.Millisecond)
	before := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		c, err := Dial(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+5 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+5 {
		t.Fatalf("goroutines grew from %d to %d after 20 dials", before, n)
	}
}

// The handshake is bounded by ctx: a server that accepts TCP but never
// speaks SSH must not hang Dial.
func TestDialHandshakeHonoursContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Dial(ctx, Config{Host: ln.Addr().String(), User: "admin", Password: "pw", InsecureHostKey: true})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("Dial took %s", time.Since(start))
	}
}

// Ending ctx closes a connected client.
func TestDialClosesOnContextEnd(t *testing.T) {
	srv := sshxtest.Start(t)
	ctx, cancel := context.WithCancel(context.Background())
	c, err := Dial(ctx, Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	done := make(chan struct{})
	go func() { _ = c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("client still open after ctx ended")
	}
}
