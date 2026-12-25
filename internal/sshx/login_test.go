package sshx_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

func hostKey(t *testing.T, addr string) ssh.PublicKey {
	t.Helper()
	var key ssh.PublicKey
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.Password("pw")},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { key = k; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	return key
}

func knownHosts(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// CheckLogin logs in and out, runs nothing, and each way it can fail says
// what to do about it.
func TestCheckLogin(t *testing.T) {
	srv := sshxtest.Start(t)
	key := hostKey(t, srv.Addr)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	otherKey, _ := ssh.NewPublicKey(other)
	good := knownHosts(t, knownhosts.Line([]string{srv.Addr}, key))
	ctx := context.Background()

	if err := sshx.CheckLogin(ctx, sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", KnownHosts: good}); err != nil {
		t.Fatalf("a good login failed: %v", err)
	}
	for _, c := range []struct {
		name, password, known string
		want                  []string
	}{
		{"wrong password", "not-the-password", good, []string{"unable to authenticate"}},
		{"host not known", "pw", knownHosts(t), []string{"key is unknown", "has no key for " + srv.Addr, ssh.FingerprintSHA256(key), "log in to the host once with ssh"}},
		{"another key", "pw", knownHosts(t, knownhosts.Line([]string{srv.Addr}, otherKey)), []string{"key mismatch", "has another key", ssh.FingerprintSHA256(key)}},
		{"no known_hosts file", "pw", filepath.Join(t.TempDir(), "none"), []string{"known_hosts", "no such file", "log in to the host once with ssh"}},
	} {
		err := sshx.CheckLogin(ctx, sshx.Config{Host: srv.Addr, User: "admin", Password: c.password, KnownHosts: c.known})
		if err == nil {
			t.Errorf("%s: no error", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q isn't in the error: %v", c.name, w, err)
			}
		}
		if c.password != "pw" && strings.Contains(err.Error(), c.password) {
			t.Errorf("%s: the password is in the error: %v", c.name, err)
		}
	}
	var ke *knownhosts.KeyError
	if err := sshx.CheckLogin(ctx, sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", KnownHosts: knownHosts(t)}); !errors.As(err, &ke) {
		t.Errorf("the host key error is lost: %v", err)
	}
	if n := len(srv.Execs()) + len(srv.Lines()); n != 0 {
		t.Errorf("%d commands ran", n)
	}
}

// Without HOME, as in a systemd system service, the known_hosts file of the
// user's home folder on record is used.
func TestKnownHostsWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	_, err := sshx.Config{Host: "nas01.example.com", User: "admin", Password: "pw"}.ClientConfig()
	if err != nil && strings.Contains(err.Error(), "HOME is not defined") {
		t.Skip("the system has no home folder on record for this user")
	}
	if err != nil && !strings.Contains(err.Error(), "no such file") {
		t.Fatal(err)
	}
}
