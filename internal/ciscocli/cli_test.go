package ciscocli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// strictTerm is a fake Cisco terminal line that, like a real terminal,
// treats every carriage return and every line feed as a key press of Enter
// and answers an empty line with a fresh prompt. A client that ends lines
// with "\r\n" therefore gets two prompts per command.
//
// Its paste instruction ends in "quit" on a line by itself and a full stop,
// as the IOS PEM terminal import's does (Cisco community thread "Cisco2921
// WebVPN can not import certificate for AnyConnect", IOS 15), written
// without a line break after it, the worst case for the reader.
type strictTerm struct {
	mu             sync.Mutex
	paste          bool
	pasted         []string
	confirmPending bool
	confirmAnswers []string
	commands       []string
}

func (f *strictTerm) answer(line string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, line)
	if f.confirmPending {
		f.confirmPending = false
		f.confirmAnswers = append(f.confirmAnswers, line)
		return "\r\nfixture confirmation answered\r\nsw1#"
	}
	if f.paste {
		if line == "quit" {
			f.paste = false
			return "\r\nfake: PKCS12 taken\r\nsw1(config)#"
		}
		f.pasted = append(f.pasted, line)
		return ""
	}
	switch {
	case line == "":
		return "\r\nsw1#"
	case line == "terminal length 0":
		return "\r\nsw1#"
	case line == "show fixture-status":
		f.confirmPending = true
		return "\r\nShow extra fixture details? [yes/no]:"
	case line == "show no-reply":
		return ""
	case line == "show version":
		return "\r\nfake: version 17.09.04a\r\nsw1#"
	case line == "show running-config":
		// A synthetic maintenance note compares prompts on two switches.
		return "\r\nMaintenance note:\r\nother-switch#\r\nEnd of note\r\nsw1#"

	case strings.HasPrefix(line, "crypto pki import "):
		f.paste = true
		return "\r\n% fake: paste, then \"quit\" on a line by itself."
	}
	return "\r\n% Invalid input: fake: unknown command\r\nsw1#"
}

func startStrictTerm(t *testing.T) (*ssh.Client, *strictTerm) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &strictTerm{}
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nch := range chans {
			ch, creqs, err := nch.Accept()
			if err != nil {
				return
			}
			go func() {
				for r := range creqs {
					_ = r.Reply(r.Type == "pty-req" || r.Type == "shell", nil)
					if r.Type == "shell" {
						go f.serve(ch)
					}
				}
			}()
		}
	}()
	client, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "admin",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second}) //nolint:gosec // test server
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client, f
}

func (f *strictTerm) serve(ch ssh.Channel) {
	defer ch.Close()
	_, _ = io.WriteString(ch, "\r\nsw1#")
	var line []byte
	buf := make([]byte, 1)
	for {
		if _, err := ch.Read(buf); err != nil {
			return
		}
		if buf[0] != '\r' && buf[0] != '\n' {
			line = append(line, buf[0])
			continue
		}
		_, _ = io.WriteString(ch, f.answer(string(line)))
		line = line[:0]
	}
}

func TestSessionStaysInStepOnStrictTerminal(t *testing.T) {
	client, f := startStrictTerm(t)
	cli, err := Open(client, "", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.Run("terminal length 0", ""); err != nil {
		t.Fatal(err)
	}
	out, err := cli.Run("show version", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "fake: version 17.09.04a") {
		t.Fatalf("show version returned %q: the session is out of step with the device", out)
	}
	lines := []string{"MIIKYQIBAzCCCi8GCSqGSIb3DQEHAaCCCiAEggocMIIKGDCCBM8GCSqGSIb3DQEH", "BqCCBMAwggS8AgEAMIIEtQYJKoZIhvcNAQcBMBwGCiqGSIb3DQEMAQMwDgQI"}
	out, err = cli.Paste("crypto pki import TP pkcs12 terminal password x", lines, "yes")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "fake: PKCS12 taken") {
		t.Fatalf("paste output %q", out)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Join(f.pasted, "|") != strings.Join(lines, "|") {
		t.Fatalf("device received %q, want %q (a blank line would end the paste early)", f.pasted, lines)
	}
}

func TestSecretRedactedFromErrors(t *testing.T) {
	client, _ := startStrictTerm(t)
	cli, err := Open(client, "", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	const secret = "Zq7Secretpass"
	cli.Secret(secret)
	// The fake rejects "crypto ca import": both Run and Paste fail with the
	// command in the error.
	_, err = cli.Run("crypto ca import TP pkcs12 "+secret, "")
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "***") {
		t.Fatalf("Run error %v", err)
	}
	out, err := cli.Paste("crypto ca import TP pkcs12 "+secret, []string{"AAAA"}, "")
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(out, secret) || !strings.Contains(err.Error(), "***") {
		t.Fatalf("Paste error %v, output %q", err, out)
	}
}

func TestSessionAnswersUnexpectedConfirmationNo(t *testing.T) {
	client, fixture := startStrictTerm(t)
	cli, err := Open(client, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	out, err := cli.Run("show fixture-status", "")
	if err != nil || !strings.Contains(out, "fixture confirmation answered") {
		t.Fatalf("benign command did not complete: %v, output %q", err, out)
	}

	fixture.mu.Lock()
	answers := slices.Clone(fixture.confirmAnswers)
	fixture.mu.Unlock()
	if !slices.Equal(answers, []string{"no"}) {
		t.Fatalf("terminal received answers %q, want exactly [no]", answers)
	}

	out, err = cli.Run("show version", "")
	if err != nil || !strings.Contains(out, "fake: version 17.09.04a") {
		t.Fatalf("follow-up command was out of sync: %v, output %q", err, out)
	}
}

func TestReadConfigUsesCurrentPrompt(t *testing.T) {
	client, _ := startStrictTerm(t)
	cli, err := Open(client, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	out, err := cli.Run("show running-config", "")
	if err != nil || !strings.Contains(out, "End of note") {
		t.Fatalf("config read did not reach the current prompt: %v", err)
	}
	out, err = cli.Run("show version", "")
	if err != nil || !strings.Contains(out, "fake: version") {
		t.Fatalf("next command was out of sync: %v", err)
	}
}

func TestSessionTimeoutPreservesCauseAndCloses(t *testing.T) {
	client, fixture := startStrictTerm(t)
	cli, err := Open(client, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.Run("not supported", ""); !errors.Is(err, ErrCLI) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("complete refusal lost classification: %v", err)
	}
	cli.Timeout = 200 * time.Millisecond
	_, err = cli.Run("show no-reply", "")
	var timeout net.Error
	if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("lost timeout classification: %v", err)
	}
	if _, err := cli.Run("show version", ""); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("session used after losing prompt: %v", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if !slices.Equal(fixture.commands, []string{"not supported", "show no-reply"}) {
		t.Fatalf("unexpected commands: %v", fixture.commands)
	}
}

type shortWriteCloser struct{ io.WriteCloser }

func (w shortWriteCloser) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestSessionShortWriteCloses(t *testing.T) {
	client, _ := startStrictTerm(t)
	cli, err := Open(client, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	cli.w = shortWriteCloser{cli.w}
	if _, err := cli.Run("show version", ""); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("wanted short write, got %v", err)
	}
	if _, err := cli.Run("show version", ""); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("session remained usable: %v", err)
	}
}
