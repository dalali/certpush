package ciscocli

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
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
// Its paste instruction uses the IOS wording of the PEM terminal import
// (Cisco community thread "Cisco2921 WebVPN can not import certificate for
// AnyConnect", IOS 15):
//
//	% End with a blank line or "quit" on a line by itself.
//
// written without a line break after it, the worst case for the reader.
type strictTerm struct {
	mu     sync.Mutex
	paste  bool
	pasted []string
}

func (f *strictTerm) answer(line string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.paste {
		if line == "quit" {
			f.paste = false
			return "\r\nCRYPTO_PKI: Imported PKCS12 file successfully.\r\nsw1(config)#"
		}
		f.pasted = append(f.pasted, line)
		return ""
	}
	switch {
	case line == "":
		return "\r\nsw1#"
	case line == "terminal length 0":
		return "\r\nsw1#"
	case line == "show version":
		return "\r\nCisco IOS XE Software, Version 17.09.04a\r\nsw1#"
	case strings.HasPrefix(line, "crypto pki import "):
		f.paste = true
		return "\r\n% Enter the base 64 encoded pkcs12.\r\n% End with a blank line or \"quit\" on a line by itself."
	}
	return "\r\n% Invalid input detected at '^' marker.\r\nsw1#"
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
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}) //nolint:gosec // test server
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
	cli, err := Open(client, "", 5*time.Second)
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
	if !strings.Contains(out, "Version 17.09.04a") {
		t.Fatalf("show version returned %q: the session is out of step with the device", out)
	}
	lines := []string{"MIIKYQIBAzCCCi8GCSqGSIb3DQEHAaCCCiAEggocMIIKGDCCBM8GCSqGSIb3DQEH", "BqCCBMAwggS8AgEAMIIEtQYJKoZIhvcNAQcBMBwGCiqGSIb3DQEMAQMwDgQI"}
	out, err = cli.Paste("crypto pki import TP pkcs12 terminal password x", lines, "yes")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Imported PKCS12 file successfully") {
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
	cli, err := Open(client, "", 5*time.Second)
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
