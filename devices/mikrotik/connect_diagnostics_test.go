package mikrotik

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func assertSafeConnectTree(t *testing.T, err error, private ...string) {
	t.Helper()
	if err == nil {
		return
	}
	for _, forbidden := range private {
		if forbidden != "" && strings.Contains(err.Error(), forbidden) {
			t.Fatal("private connection detail retained in error tree")
		}
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range u.Unwrap() {
			assertSafeConnectTree(t, child, private...)
		}
	case interface{ Unwrap() error }:
		assertSafeConnectTree(t, u.Unwrap(), private...)
	}
}

func TestRouterOSConnectDiagnostics(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"wrong user", "SSH login refused"},
		{"wrong password", "SSH login refused"},
		{"wrong key", "SSH login refused"},
		{"unknown host key", "SSH host key is unknown"},
		{"changed host key", "SSH host key has changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			d := newDev(t, srv, false)
			private := []string{srv.Addr, "fixture-private-user", "fixture-private-password"}
			switch tc.name {
			case "wrong user":
				d.cfg.SSH.User = "fixture-private-user"
			case "wrong password":
				d.cfg.SSH.Password = "fixture-private-password"
			case "wrong key":
				_, key, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				block, err := ssh.MarshalPrivateKey(key, "fixture key")
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(t.TempDir(), "fixture-private-key-file")
				if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
					t.Fatal(err)
				}
				d.cfg.SSH.Password = ""
				d.cfg.SSH.KeyFile = path
				private = append(private, path)
			default:
				path := filepath.Join(t.TempDir(), "fixture-private-known-hosts")
				content := ""
				if tc.name == "changed host key" {
					pub, _, err := ed25519.GenerateKey(rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					key, err := ssh.NewPublicKey(pub)
					if err != nil {
						t.Fatal(err)
					}
					content = knownhosts.Line([]string{knownhosts.Normalize(srv.Addr)}, key) + "\n"
					private = append(private, ssh.FingerprintSHA256(key))
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
				d.cfg.SSH.InsecureHostKey = false
				d.cfg.SSH.KnownHosts = path
				private = append(private, path)
			}
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)})
			if err == nil || !strings.Contains(devmsg.Safe(err), tc.want) ||
				errors.Is(err, certpush.ErrOutcomeUnknown) || len(srv.Execs()) != 0 {
				t.Fatalf("wrong pre-dispatch diagnostic: %v", err)
			}
			assertSafeConnectTree(t, err, private...)
		})
	}
}

func TestRouterOSConnectUnreachableAndOpaque(t *testing.T) {
	srv := sshxtest.Start(t)
	d := newDev(t, srv, false)
	for _, tc := range []struct {
		cause error
		want  string
	}{
		{&net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 22}, Err: syscall.ECONNREFUSED}, "router could not be reached"},
		{fmt.Errorf("fixture-private-router-text"), "SSH command or transfer did not complete"},
	} {
		err := d.install(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)}, func(context.Context, sshx.Config) (*ssh.Client, error) {
			return nil, tc.cause
		})
		if err == nil || !strings.Contains(devmsg.Safe(err), tc.want) || errors.Is(err, certpush.ErrOutcomeUnknown) {
			t.Fatalf("wrong connection disposition: %v", err)
		}
		if errors.Is(tc.cause, syscall.ECONNREFUSED) && !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatal("safe dial cause lost")
		}
		assertSafeConnectTree(t, err, "192.0.2.10", "fixture-private-router-text")
	}
}
