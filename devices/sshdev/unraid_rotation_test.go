package sshdev

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// The public WebGUI guide identifies a single custom certificate bundle
// by server name. Simulate the file operations in a test directory; no
// nginx command runs on the test host.
// https://docs.unraid.net/unraid-os/manual/security/secure-webgui-ssl/
func TestUnraidBundleRenewalAndFailedReload(t *testing.T) {
	for _, name := range []string{"tower", "TowerLab", "tower-02"} {
		t.Run(name, func(t *testing.T) {
			h := startShellHost(t)
			const file = "unraid-bundle.pem"
			bundle := "/boot/config/ssl/certs/" + name + "_unraid_bundle.pem"
			orig := h.srv.OnExec
			var mu sync.Mutex
			reloads := 0
			failReload := false
			h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
				switch cmd {
				case "hostname -s 2>/dev/null || hostname":
					return name + "\n", 0
				case "/etc/rc.d/rc.nginx reload":
					mu.Lock()
					defer mu.Unlock()
					reloads++
					if failReload {
						return "fixture nginx reload refused", 1
					}
					return "", 0
				default:
					if !strings.Contains(cmd, bundle) {
						t.Error("unexpected file target in Unraid fixture")
						return "", 1
					}
					// Rewrite only the preset's exact bundle path before
					// letting the fixture run its local shell commands.
					return orig(strings.ReplaceAll(cmd, bundle, h.path(file)), stdin)
				}
			}
			clearSSHEnv(t)
			t.Setenv(EnvHost, h.srv.Addr)
			t.Setenv(EnvUser, "admin")
			t.Setenv(EnvPassword, "pw")
			t.Setenv(EnvInsecureHostKey, "true")
			cfg, err := PresetConfigFromEnv("unraid")
			if err != nil {
				t.Fatal(err)
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			leaf, chain, key := testcert.Issued(true, strings.ToLower(name)+".example.test")
			old := certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
			leaf, key = testcert.SelfSigned(strings.ToLower(name) + ".example.test")
			next := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
			for i, c := range []certpush.Certificate{old, old, next, next} {
				mu.Lock()
				failReload = i == 2
				mu.Unlock()
				err := d.Install(t.Context(), c)
				want := c
				if i == 2 {
					if err == nil || !strings.Contains(err.Error(), "old files put back") {
						t.Fatalf("failed reload did not confirm bundle rollback: %v", err)
					}
					want = old
				} else if err != nil {
					t.Fatal(err)
				}
				if h.read(t, file) != string(joinPEM(want.FullChain(), want.KeyPEM)) {
					t.Fatal("bundle order, contents or rollback changed")
				}
				info, err := os.Stat(h.path(file))
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o600 {
					t.Fatalf("synthetic private bundle mode: got %o, want 600", info.Mode().Perm())
				}
				if len(h.leftovers(t)) != 0 {
					t.Fatal("left a temporary or backup file in the fixture")
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if reloads != 4 {
				t.Fatalf("got %d reloads for four attempts", reloads)
			}
			uploads, writes := 0, 0
			for _, call := range h.srv.Execs() {
				if strings.HasPrefix(call.Cmd, "umask 077 && cat > ") {
					uploads++
				}
				if strings.HasPrefix(call.Cmd, "(umask 077 && cat ") {
					writes++
				}
			}
			if uploads != 4 || writes != 4 {
				t.Fatalf("private creation flags: got %d uploads and %d writes, want four of each", uploads, writes)
			}
		})
	}
}

// A missing server name cannot be substituted into the documented bundle
// path, so the preset must stop before writing or reloading.
func TestUnraidUnresolvedHostNameWritesNothing(t *testing.T) {
	for _, answer := range []struct {
		name, stdout string
		code         uint32
	}{
		{"empty", " \n", 0},
		{"unavailable", "", 1},
	} {
		t.Run(answer.name, func(t *testing.T) {
			h := startShellHost(t)
			h.srv.OnExec = func(cmd, _ string) (string, uint32) {
				if cmd != "hostname -s 2>/dev/null || hostname" {
					t.Error("Unraid attempted a write or reload without a hostname")
				}
				return answer.stdout, answer.code
			}
			clearSSHEnv(t)
			t.Setenv(EnvHost, h.srv.Addr)
			t.Setenv(EnvUser, "admin")
			t.Setenv(EnvPassword, "pw")
			t.Setenv(EnvInsecureHostKey, "true")
			cfg, err := PresetConfigFromEnv("unraid")
			if err != nil {
				t.Fatal(err)
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("tower.example.test")
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), "read host name") || len(h.srv.Execs()) != 1 {
				t.Fatalf("unresolved server name was not refused: %v", err)
			}
		})
	}
}

// Hold the exact fixture command, then cancel the local SSH connection.
// Only file preservation is asserted: a real service may have accepted
// a reload before its reply was interrupted.
func TestUnraidCancellationKeepsPreviousBundle(t *testing.T) {
	const file = "unraid-bundle.pem"
	const hostname = "TowerLab"
	const bundle = "/boot/config/ssl/certs/TowerLab_unraid_bundle.pem"
	for _, stop := range []string{"host name", "upload", "backup", "replace", "reload"} {
		t.Run(stop, func(t *testing.T) {
			h := startShellHost(t)
			h.write(t, file, "fixture previous bundle")
			orig := h.srv.OnExec
			reached, release := make(chan struct{}, 1), make(chan struct{})
			defer close(release)
			h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
				step := ""
				switch {
				case cmd == "hostname -s 2>/dev/null || hostname":
					step = "host name"
				case strings.HasPrefix(cmd, "umask 077 && cat > "):
					step = "upload"
				case strings.HasPrefix(cmd, "for f in "):
					step = "backup"
				case strings.HasPrefix(cmd, "(umask 077 && cat "):
					step = "replace"
				case cmd == "/etc/rc.d/rc.nginx reload":
					step = "reload"
				}
				if step == stop {
					select {
					case reached <- struct{}{}:
					default:
					}
					<-release
					return "", 1
				}
				if step == "host name" {
					return hostname + "\n", 0
				}
				if step == "reload" {
					return "", 0
				}
				if !strings.Contains(cmd, bundle) {
					t.Error("unexpected file target in Unraid fixture")
					return "", 1
				}
				return orig(strings.ReplaceAll(cmd, bundle, h.path(file)), stdin)
			}
			clearSSHEnv(t)
			t.Setenv(EnvHost, h.srv.Addr)
			t.Setenv(EnvUser, "admin")
			t.Setenv(EnvPassword, "pw")
			t.Setenv(EnvInsecureHostKey, "true")
			cfg, err := PresetConfigFromEnv("unraid")
			if err != nil {
				t.Fatal(err)
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("towerlab.example.test")
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key}) }()
			select {
			case <-reached:
				cancel()
			case err := <-done:
				t.Fatalf("finished before the expected command: %v", err)
			case <-ctx.Done():
				t.Fatal("the expected command was not reached")
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("reported a successful install after cancellation")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("cancellation did not return")
			}
			if h.read(t, file) != "fixture previous bundle" || len(h.leftovers(t)) != 0 {
				t.Fatal("the interrupted install did not restore the previous bundle and remove its temporary files")
			}
		})
	}
}
