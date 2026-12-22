package sshdev

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
)

type execCall struct {
	cmd   string
	stdin string
}

// fakeSSH accepts password "pw", records every exec request with its stdin
// and reports success.
func fakeSSH(t *testing.T) (addr string, calls func() []execCall) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "admin" && string(p) == "pw" {
			return nil, nil
		}
		return nil, io.EOF
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var recorded []execCall
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, creqs, err := nch.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range creqs {
							if req.Type != "exec" {
								_ = req.Reply(false, nil)
								continue
							}
							n := binary.BigEndian.Uint32(req.Payload[:4])
							cmd := string(req.Payload[4 : 4+n])
							_ = req.Reply(true, nil)
							data, _ := io.ReadAll(ch)
							mu.Lock()
							recorded = append(recorded, execCall{cmd, string(data)})
							mu.Unlock()
							_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
							return
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String(), func() []execCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]execCall(nil), recorded...)
	}
}

func TestInstallWritesFilesAndReloads(t *testing.T) {
	addr, calls := fakeSSH(t)
	d, err := New(Config{Host: addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/etc/ssl/my cert.pem", KeyPath: "/etc/ssl/key.pem", ReloadCmd: "systemctl reload nginx"})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n"), ChainPEM: []byte("CHAIN\n"), KeyPEM: []byte("KEY\n")})
	if err != nil {
		t.Fatal(err)
	}
	got := calls()
	want := []execCall{
		{"umask 077 && cat > '/etc/ssl/key.pem'", "KEY\n"},
		{"cat > '/etc/ssl/my cert.pem'", "CERT\nCHAIN\n"},
		{"systemctl reload nginx", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d calls: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d: got %+v want %+v", i, got[i], want[i])
		}
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote("a'b"); got != `'a'"'"'b'` {
		t.Fatal(got)
	}
}

func TestAddress(t *testing.T) {
	d, _ := New(Config{Host: "nas.example.com", User: "u", CertPath: "c", KeyPath: "k"})
	if d.Address() != "nas.example.com:443" {
		t.Fatal(d.Address())
	}
}
