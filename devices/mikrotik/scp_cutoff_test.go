package mikrotik

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"golang.org/x/crypto/ssh"
)

// cutoffSCP is a loopback-only synthetic SSH peer. It receives the entire
// key transfer but never acknowledges that transfer. It keeps only names
// and byte counts, not the synthetic key itself.
func cutoffSCP(t *testing.T, afterKey func()) (string, <-chan []string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil },
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	targets := make(chan []string, 1)
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("fixture server did not exit")
		}
	})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(reqs)
		var seen []string
		for next := range chans {
			ch, requests, err := next.Accept()
			if err != nil {
				return
			}
			req, ok := <-requests
			var p struct{ Command string }
			if !ok || req.Type != "exec" || ssh.Unmarshal(req.Payload, &p) != nil {
				return
			}
			if p.Command == collisionInventoryCmd {
				if req.Reply(true, nil) != nil {
					return
				}
				_, _ = io.WriteString(ch, fixtureCollisionInventory())
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{}))
				_ = ch.Close()
				continue
			}
			name, ok := strings.CutPrefix(p.Command, "scp -t ")
			if !ok {
				return
			}
			if req.Reply(true, nil) != nil {
				return
			}
			if _, err := ch.Write([]byte{0}); err != nil {
				return
			}
			r := bufio.NewReader(ch)
			header, err := r.ReadString('\n')
			f := strings.Fields(header)
			if err != nil || len(f) != 3 || f[0] != "C0600" || f[2] != path.Base(name) {
				return
			}
			size, err := strconv.Atoi(f[1])
			if err != nil || size < 1 || size > 4096 {
				return
			}
			if _, err := ch.Write([]byte{0}); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, r, int64(size)); err != nil {
				return
			}
			if end, err := r.ReadByte(); err != nil || end != 0 {
				return
			}
			seen = append(seen, name)
			if strings.HasSuffix(name, ".key") {
				targets <- seen
				afterKey()
				return // close before the key transfer's final acknowledgement
			}
			if _, err := ch.Write([]byte{0}); err != nil {
				return
			}
			if _, err := io.Copy(io.Discard, r); err != nil {
				return
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{}))
			_ = ch.Close()
		}
	}()
	return ln.Addr().String(), targets
}

func TestCleanupAfterKeyUploadLosesFinalAcknowledgement(t *testing.T) {
	for _, cancelRun := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel=%t", cancelRun), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			firstAddr, received := cutoffSCP(t, func() {
				if cancelRun {
					cancel()
				}
			})
			cleanup := sshxtest.Start(t)
			router(cleanup, nil)
			d := newDev(t, cleanup, false)
			dials := 0
			open := func(c context.Context, cfg sshx.Config) (*ssh.Client, error) {
				dials++
				if dials == 1 {
					cfg.Host = firstAddr
				}
				return sshx.Dial(c, cfg)
			}
			err := d.install(ctx, certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)}, open)
			if err == nil || !strings.Contains(err.Error(), "copy key") || (cancelRun && !errors.Is(err, context.Canceled)) {
				t.Fatalf("expected the interrupted key upload, got %v", err)
			}
			select {
			case names := <-received:
				cmds := cleanup.Execs()
				if len(names) != 2 || !strings.HasSuffix(names[1], ".key") || dials != 2 || len(cmds) != 1 ||
					cmds[0].Cmd != stagingCleanupCmd(names) || strings.Contains(err.Error(), "cleanup not confirmed") {
					t.Fatal("cleanup did not confirm removal of the exact unacknowledged key and certificate")
				}
			default:
				t.Fatal("fixture did not receive the whole synthetic key before the cutoff")
			}
		})
	}
}
