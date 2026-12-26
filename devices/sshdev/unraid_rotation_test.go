package sshdev

import (
	"os"
	"strings"
	"sync"
	"testing"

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
		})
	}
}
