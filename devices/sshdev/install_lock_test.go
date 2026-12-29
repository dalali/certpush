package sshdev

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

func TestInstallSerializesOverlappingDestinationsThroughReload(t *testing.T) {
	for _, byAlias := range []bool{false, true} {
		name := "one shared target"
		if byAlias {
			name = "one target through symlink"
		}
		t.Run(name, func(t *testing.T) {
			h := startShellHost(t)
			h.write(t, "cert.pem", "OLD CERT\n")
			h.write(t, "key.pem", "OLD KEY\n")
			h.write(t, "other-cert.pem", "OTHER OLD CERT\n")
			first := h.device(t, "fixture-reload")
			second := h.device(t, "true")
			second.cfg.CertPath = h.path("other-cert.pem")
			if byAlias {
				if err := os.Symlink("key.pem", h.path("aliased-key.pem")); err != nil {
					t.Fatal(err)
				}
				second.cfg.KeyPath = h.path("aliased-key.pem")
			}
			entered := make(chan struct{})
			release := make(chan struct{})
			var unblock sync.Once
			defer unblock.Do(func() { close(release) })
			base := h.srv.OnExec
			h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
				if cmd == first.cfg.ReloadCmd {
					close(entered)
					<-release
					return "", 0
				}
				return base(cmd, stdin)
			}
			done := make(chan error, 1)
			go func() { done <- first.Install(t.Context(), newPair) }()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("initial install never reached reload: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("fixture reload did not start")
			}
			privateDir := h.path("install-lock")
			entries, err := os.ReadDir(privateDir)
			if err != nil || len(entries) != 1 || !entries[0].IsDir() {
				t.Fatalf("expected one private operation directory: %v", err)
			}
			for _, path := range []string{privateDir, privateDir + "/" + entries[0].Name(), privateDir + "/" + entries[0].Name() + "/0"} {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm()&0077 != 0 {
					t.Fatalf("stage accessible outside its owner: %v", err)
				}
			}
			other := certpush.Certificate{KeyPEM: []byte("SECOND KEY\n"), CertPEM: []byte("SECOND CERT\n")}
			before := len(h.srv.Execs())
			if err := second.Install(t.Context(), other); err == nil || !strings.Contains(err.Error(), "another install") {
				t.Fatalf("overlapping operation entered: %v", err)
			}
			if len(h.srv.Execs()) != before+1 || h.read(t, "key.pem") != "NEW KEY\n" ||
				h.read(t, "cert.pem") != "NEW CERT\n" || h.read(t, "other-cert.pem") != "OTHER OLD CERT\n" ||
				h.read(t, "key.pem"+oldSuffix) != "OLD KEY\n" {
				t.Fatal("blocked operation changed active or recovery files")
			}
			unblock.Do(func() { close(release) })
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err := second.Install(t.Context(), other); err != nil {
				t.Fatalf("retry after confirmed completion failed: %v", err)
			}
			if h.read(t, "key.pem") != "SECOND KEY\n" || h.read(t, "other-cert.pem") != "SECOND CERT\n" {
				t.Fatal("second operation wrote the wrong pair")
			}
			if _, err := os.Stat(privateDir); !os.IsNotExist(err) {
				t.Fatal("confirmed installs did not remove their private staging/lock")
			}
		})
	}
}

func TestInstallLeavesExistingLockObjectUntouched(t *testing.T) {
	h := startShellHost(t)
	if err := os.Symlink(h.path("nonexistent"), h.path("install-lock")); err != nil {
		t.Fatal(err)
	}
	if err := h.device(t, "true").Install(t.Context(), newPair); err == nil || !strings.Contains(err.Error(), "another install") {
		t.Fatalf("existing lock object did not block: %v", err)
	}
	if got, err := os.Readlink(h.path("install-lock")); err != nil || got != h.path("nonexistent") {
		t.Fatal("existing lock object was modified")
	}
}
