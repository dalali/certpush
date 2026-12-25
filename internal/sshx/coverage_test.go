package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestDialRejectsChangedKnownHostKey(t *testing.T) {
	srv := sshxtest.Start(t)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := ssh.NewPublicKey(other)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize(srv.Addr)}, expected) + "\n"
	if err := os.WriteFile(file, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := Dial(ctx, Config{Host: srv.Addr, User: "admin", Password: "pw", KnownHosts: file})
	if client != nil {
		client.Close()
		t.Fatal("connected to a server with a changed key")
	}
	var changed *knownhosts.KeyError
	if !errors.As(err, &changed) || len(changed.Want) != 1 {
		t.Fatalf("dial error = %v, want mismatched known host key", err)
	}
}

func TestOpenShellTimesOutWhenPromptNeverArrives(t *testing.T) {
	srv := sshxtest.Start(t)
	closed := make(chan struct{})
	srv.Shell = func(rw io.ReadWriter) {
		defer close(closed)
		_, _ = io.Copy(io.Discard, rw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := Dial(ctx, Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sh, err := OpenShell(client, "fixture> ", 150*time.Millisecond)
	if sh != nil {
		sh.Close()
		t.Fatal("opened a shell without the expected prompt")
	}
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("open error = %v, want prompt timeout", err)
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("timed-out session stayed open")
	}
}

func TestShellCommandStopsWhenDialContextCanceled(t *testing.T) {
	srv := sshxtest.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.OnLine = func(string) string { cancel(); return "\x00close" }
	client, err := Dial(ctx, Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sh, err := OpenShell(client, srv.Prompt, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	if _, err := sh.Command("fixture command", 10*time.Second); err == nil || ctx.Err() != context.Canceled {
		t.Fatalf("command error = %v; context = %v, want failed command after cancellation", err, ctx.Err())
	}
	if err := sh.Send("unexpected follow-up"); err == nil {
		t.Fatal("command accepted after connection was canceled")
	}
}
