package sshdev

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestUnraidPresetUsesServerNameAndReloadsNginx(t *testing.T) {
	// Unraid Docs, Securing your connection: custom certs use the server
	// name as the prefix of [servername]_unraid_bundle.pem. The Unraid
	// community's "Programmatically provision SSL certificate" thread
	// demonstrates the WebGUI nginx reload after replacing the bundle.
	const hostname = "TowerLab"
	const bundle = "/boot/config/ssl/certs/TowerLab_unraid_bundle.pem"
	const reload = "/etc/rc.d/rc.nginx reload"
	const readName = "hostname -s 2>/dev/null || hostname"
	leaf, key := testcert.SelfSigned("towerlab.example.test")
	for _, missing := range []bool{false, true} {
		sub := "bundle written before reload"
		if missing {
			sub = "certificate directory missing"
		}
		t.Run(sub, func(t *testing.T) {
			clearSSHEnv(t)
			srv := sshxtest.Start(t)
			srv.OnExec = func(cmd, _ string) (string, uint32) {
				if cmd == readName {
					return hostname + "\n", 0
				}
				if missing && cmd == "umask 077 && cat > '"+bundle+tmpSuffix+"'" {
					return "", 1
				}
				return "", 0
			}
			t.Setenv(EnvHost, srv.Addr)
			t.Setenv(EnvUser, "admin") // the in-process SSH server’s synthetic login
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
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			calls := srv.Execs()
			if len(calls) < 3 || calls[0].Cmd != readName || calls[1].Cmd != checkRecoveryCopies([]string{bundle}) ||
				!strings.Contains(calls[2].Cmd, bundle+tmpSuffix) {
				t.Fatalf("expected upload using the original name and case: %v", err)
			}
			if missing {
				if err == nil || !strings.Contains(err.Error(), "upload combined file") {
					t.Fatalf("missing directory error not reported: %v", err)
				}
				for _, call := range calls[3:] {
					if !strings.HasPrefix(call.Cmd, "rm -f ") {
						t.Fatalf("Unraid changed files or reloaded after upload failed: %q", call.Cmd)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			calls = withoutCopyRemoval(calls)
			if calls[len(calls)-1].Cmd != reload {
				t.Fatal("nginx should reload after the new bundle is written")
			}
			files := remoteFiles(t, calls[:len(calls)-1])
			if len(files) != 1 || files[bundle] != string(leaf)+string(key) {
				t.Fatal("expected one certificate-first bundle bearing the server's case-sensitive name")
			}
		})
	}
}
