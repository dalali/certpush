package ciscocli

import (
	"bufio"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

func TestPromptFailureClosesInteractiveSession(t *testing.T) {
	for _, tc := range []struct{ name, banner, want string }{
		{"no initial prompt", "", "waiting for the CLI prompt"},
		{"unprivileged session", "fixture>", "set the enable password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			received := make(chan string, 1)
			srv.Shell = func(rw io.ReadWriter) {
				_, _ = io.WriteString(rw, tc.banner)
				data, _ := io.ReadAll(rw)
				received <- string(data)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := sshx.Dial(ctx, sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			timeout := 10 * time.Second
			if tc.name == "no initial prompt" {
				timeout = 150 * time.Millisecond
			}
			cli, err := Open(c, "", timeout)
			if cli != nil {
				cli.Close()
				t.Fatal("session opened without a privileged prompt")
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("open error = %v, want %q", err, tc.want)
			}
			select {
			case data := <-received:
				if data != "" {
					t.Fatal("client sent input without an authorized prompt")
				}
			case <-ctx.Done():
				t.Fatal("failed session was not closed")
			}
		})
	}
}

func TestPasteDoesNotSendCertificateWhenInputIsNotRequested(t *testing.T) {
	srv := sshxtest.Start(t)
	sent := make(chan string, 1)
	srv.Shell = func(rw io.ReadWriter) {
		_, _ = io.WriteString(rw, "fixture#")
		r := bufio.NewReader(rw)
		first, _ := r.ReadString('\n')
		_, _ = io.WriteString(rw, "\r\nfixture#")
		rest, _ := io.ReadAll(r)
		sent <- first + string(rest)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := sshx.Dial(ctx, sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cli, err := Open(c, "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_, err = cli.Paste("fixture import", []string{"fixture-payload"}, "")
	if err == nil || !strings.Contains(err.Error(), "did not ask for terminal input") {
		t.Fatalf("paste error = %v, want missing input request", err)
	}
	_ = cli.Close()
	select {
	case commands := <-sent:
		if commands != "fixture import\n" {
			t.Fatal("client sent certificate input after refusal")
		}
	case <-ctx.Done():
		t.Fatal("fixture session did not close")
	}
}
