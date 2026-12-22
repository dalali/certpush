package sshx

import (
	"context"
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
