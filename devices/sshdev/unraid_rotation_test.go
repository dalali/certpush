package sshdev

import (
	"context"
	"crypto/tls"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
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
			leaf, chain, key = testcert.Issued(false, strings.ToLower(name)+".example.test")
			ecChain := certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
			leaf, chain, key = testcert.Issued(true, strings.ToLower(name)+".example.test")
			if string(chain) == string(ecChain.ChainPEM) {
				t.Fatal("fixture must change the intermediate")
			}
			rsaChain := certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
			attempts := []certpush.Certificate{old, old, next, next, ecChain, rsaChain}
			for i, c := range attempts {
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
			if reloads != len(attempts) {
				t.Fatalf("got %d reloads for %d attempts", reloads, len(attempts))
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
			if uploads != len(attempts) || writes != len(attempts) {
				t.Fatalf("private creation flags: got %d uploads and %d writes, want %d of each", uploads, writes, len(attempts))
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
func TestUnraidCancellationAtBundleBoundaries(t *testing.T) {
	const file = "unraid-bundle.pem"
	const hostname = "TowerLab"
	const bundle = "/boot/config/ssl/certs/TowerLab_unraid_bundle.pem"
	for _, stop := range []string{"host name", "upload", "backup", "replace", "reload", "cleanup"} {
		t.Run(stop, func(t *testing.T) {
			h := startShellHost(t)
			h.write(t, file, "fixture previous bundle")
			orig := h.srv.OnExec
			reached, release := make(chan struct{}, 1), make(chan struct{})
			var held atomic.Bool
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
				case strings.HasPrefix(cmd, "rm -f ") && strings.Contains(cmd, bundle+oldSuffix):
					step = "cleanup"
				}
				if step == stop && held.CompareAndSwap(false, true) {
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
				if stop == "cleanup" {
					if err != nil {
						t.Fatalf("a completed reload may finish idempotent cleanup over a new connection: %v", err)
					}
				} else if err == nil {
					t.Fatal("reported a successful install after cancellation before reload was confirmed")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("cancellation did not return")
			}
			want := "fixture previous bundle"
			if stop == "cleanup" {
				want = string(joinPEM(leaf, key))
			}
			if h.read(t, file) != want || len(h.leftovers(t)) != 0 {
				t.Fatal("invalid bundle or staging remains after cancellation")
			}
		})
	}
}

func TestUnraidWrongPasswordChangesNothing(t *testing.T) {
	srv := sshxtest.Start(t)
	cfg := unraidFixtureConfig(t, srv.Addr, "fixture-wrong")
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("tower.example.test")
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "unable to authenticate") ||
		strings.Contains(err.Error(), "fixture-wrong") || len(srv.Execs()) != 0 {
		t.Fatal("expected refusal without disclosing the password or running any SSH command")
	}
}

func TestUnraidMissingKeyChangesNothing(t *testing.T) {
	srv := sshxtest.Start(t)
	d, err := New(unraidFixtureConfig(t, srv.Addr, "pw"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := testcert.SelfSigned("tower.example.test")
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf})
	if err == nil || !strings.Contains(err.Error(), "a private key is required") || len(srv.Execs()) != 0 {
		t.Fatal("a bundle without a private key must not reach an SSH command")
	}
}

// The documented single bundle needs both the certificate and its key.
// This fixture rejects a mismatched pair at reload; it does not model
// how a specific Unraid release reports a reload error.
// https://docs.unraid.net/unraid-os/manual/security/secure-webgui-ssl/
func TestUnraidMismatchedBundleRollsBack(t *testing.T) {
	h := startShellHost(t)
	const file = "unraid-bundle.pem"
	const target = "/boot/config/ssl/certs/tower_unraid_bundle.pem"
	leaf, key := testcert.SelfSigned("tower.example.test")
	previous := string(joinPEM(leaf, key))
	h.write(t, file, previous)
	h.write(t, "unrelated.pem", "leave the other bundle alone")
	base := h.srv.OnExec
	h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
		switch cmd {
		case "hostname -s 2>/dev/null || hostname":
			return "tower\n", 0
		case "/etc/rc.d/rc.nginx reload":
			bundle, err := os.ReadFile(h.path(file))
			if err != nil {
				t.Error("fixture could not read the bundle")
				return "fixture read failed", 1
			}
			if _, err := tls.X509KeyPair(bundle, bundle); err != nil {
				return "fixture rejected mismatched key", 1
			}
			return "", 0
		default:
			if !strings.Contains(cmd, target) {
				t.Error("unexpected file target")
				return "fixture refused command", 1
			}
			return base(strings.ReplaceAll(cmd, target, h.path(file)), stdin)
		}
	}
	d, err := New(unraidFixtureConfig(t, h.srv.Addr, "pw"))
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey := testcert.SelfSigned("other.example.test")
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: otherKey})
	if err == nil || !strings.Contains(err.Error(), "old files put back") {
		t.Fatalf("want confirmed rollback after fixture reload refusal, got %v", err)
	}
	if h.read(t, file) != previous || h.read(t, "unrelated.pem") != "leave the other bundle alone" || len(h.leftovers(t)) != 0 {
		t.Fatal("expected the old bundle restored, unrelated file untouched and staging removed")
	}
}

func unraidFixtureConfig(t *testing.T, addr, password string) Config {
	t.Helper()
	clearSSHEnv(t)
	t.Setenv(EnvHost, addr)
	t.Setenv(EnvUser, "admin")
	t.Setenv(EnvPassword, password)
	t.Setenv(EnvInsecureHostKey, "true")
	cfg, err := PresetConfigFromEnv("unraid")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// This exercises lost replies on the Unraid bundle path. A lost reload
// reply proves nothing about a running listener, only what is on disk.
// https://docs.unraid.net/unraid-os/manual/security/secure-webgui-ssl/
func TestUnraidSlowOrLostBundleReplies(t *testing.T) {
	const file = "unraid-bundle.pem"
	const target = "/boot/config/ssl/certs/tower_unraid_bundle.pem"
	for _, phase := range []string{"host name", "upload", "backup", "replace", "reload", "cleanup", "all slow"} {
		t.Run(phase, func(t *testing.T) {
			h := startShellHost(t)
			oldLeaf, oldKey := testcert.SelfSignedRSA("tower.example.test")
			oldBundle := string(joinPEM(oldLeaf, oldKey))
			h.write(t, file, oldBundle)
			h.write(t, "unrelated.pem", "different service")
			base := h.srv.OnExec
			var dropped atomic.Bool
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
				case strings.HasPrefix(cmd, "rm -f ") && strings.Contains(cmd, target+oldSuffix):
					step = "cleanup"
				}
				if phase == "all slow" {
					time.Sleep(8 * time.Millisecond)
				}
				var out string
				var code uint32
				switch step {
				case "host name":
					out = "tower\n"
				case "reload":
					// Deliberately do not run a real daemon.
				default:
					if !strings.Contains(cmd, target) {
						t.Error("unexpected file target")
						return "fixture refused command", 1
					}
					out, code = base(strings.ReplaceAll(cmd, target, h.path(file)), stdin)
				}
				if step == phase && code == 0 && dropped.CompareAndSwap(false, true) {
					return sshxtest.Drop, 0
				}
				return out, code
			}
			d, err := New(unraidFixtureConfig(t, h.srv.Addr, "pw"))
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("tower.example.test")
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if phase != "all slow" && !dropped.Load() {
				t.Fatal("did not reach the requested phase")
			}
			want := oldBundle
			if phase == "cleanup" || phase == "all slow" {
				if err != nil {
					t.Fatalf("retry of idempotent cleanup failed: %v", err)
				}
				want = string(joinPEM(leaf, key))
			} else if err == nil {
				t.Fatal("lost reply before a confirmed reload must not report success")
			}
			wantLeftovers := 0
			if phase == "backup" {
				wantLeftovers = 1
				if h.read(t, file+oldSuffix) != oldBundle {
					t.Fatal("unconfirmed backup must be preserved")
				}
			}
			if h.read(t, file) != want || h.read(t, "unrelated.pem") != "different service" || len(h.leftovers(t)) != wantLeftovers {
				t.Fatal("wrong bundle after lost reply, unrelated file changed, or unexpected staging left behind")
			}
		})
	}
}

func TestUnraidStagingRefusalLeavesOldBundle(t *testing.T) {
	h := startShellHost(t)
	const file = "unraid-bundle.pem"
	const target = "/boot/config/ssl/certs/tower_unraid_bundle.pem"
	h.write(t, file, "fixture old bundle")
	base := h.srv.OnExec
	h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
		switch {
		case cmd == "hostname -s 2>/dev/null || hostname":
			return "tower\n", 0
		case strings.HasPrefix(cmd, "for backup in ") && strings.Contains(cmd, target+oldSuffix):
			return base(strings.ReplaceAll(cmd, target, h.path(file)), stdin)
		case strings.HasPrefix(cmd, "umask 077 && cat > ") && strings.Contains(cmd, target+tmpSuffix):
			if err := os.WriteFile(h.path(file+tmpSuffix), []byte("fixture partial write"), 0o600); err != nil {
				t.Error("failed to stage fixture")
			}
			return "fixture write refused", 1
		case strings.HasPrefix(cmd, "rm -f ") && strings.Contains(cmd, target+tmpSuffix):
			return base(strings.ReplaceAll(cmd, target, h.path(file)), stdin)
		default:
			t.Error("unexpected command after rejected staging write")
			return "fixture refused command", 1
		}
	}
	d, err := New(unraidFixtureConfig(t, h.srv.Addr, "pw"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("tower.example.test")
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "old files left in place") ||
		h.read(t, file) != "fixture old bundle" || len(h.leftovers(t)) != 0 {
		t.Fatalf("expected only the partial staging file removed, got %v", err)
	}
}
