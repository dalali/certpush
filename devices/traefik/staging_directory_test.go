package traefik

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
)

// Execute the actual staging command in a local synthetic directory (not a
// device). Inject a short marker write by replacing the shell builtin; the
// redirection still creates the partial file before the failed command.
func TestStagingDirectoryMarkerFailure(t *testing.T) {
	leaf, key := testcert.SelfSigned("proxy.example.test")
	for _, tc := range []struct {
		name, setup, marker         string
		preexisting, drop, retained bool
		status                      int
	}{
		{name: "partial marker write", setup: "printf() { command printf partial; return 7; }; ", status: 7},
		{name: "failed marker removal", setup: "printf() { command printf partial; return 7; }; rm() { return 11; }; ", status: 7, retained: true, marker: "partial"},
		{name: "failed directory removal", setup: "printf() { command printf partial; return 7; }; rmdir() { return 12; }; ", status: 7, retained: true},
		{name: "mkdir refused", setup: "mkdir() { return 9; }; ", status: 9},
		{name: "preexisting directory", preexisting: true, status: 1, retained: true, marker: "foreign marker"},
		{name: "lost acknowledgement", drop: true, retained: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sshxtest.Start(t)
			cfg := testConfig(t, s)
			root := t.TempDir()
			cfg.ConfigFile = filepath.Join(root, "managed.yaml")
			cfg.CertDir = filepath.Join(root, "certs")
			cfg.ServiceCertDir = cfg.CertDir
			if err := os.Mkdir(cfg.CertDir, 0700); err != nil {
				t.Fatal(err)
			}
			oldDir := filepath.Join(cfg.CertDir, "certpush-"+strings.Repeat("a", 32))
			if err := os.Mkdir(oldDir, 0700); err != nil {
				t.Fatal(err)
			}
			old := dynamicConfig(oldDir)
			for file, content := range map[string]string{
				cfg.ConfigFile:                     old,
				filepath.Join(oldDir, ownerMarker): cfg.ConfigFile + "\n",
				filepath.Join(oldDir, "key.pem"):   "synthetic prior key",
				filepath.Join(oldDir, "chain.pem"): "synthetic prior chain",
			} {
				if err := os.WriteFile(file, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			uploads := 0
			d.upload = func(*ssh.Client, string, []byte, os.FileMode) error {
				uploads++
				return errors.New("unexpected upload")
			}
			s.OnExec = func(cmd, _ string) (string, uint32) {
				if strings.Contains(cmd, "head -c ") {
					return old, 0
				}
				if !strings.HasPrefix(cmd, "umask 077; mkdir '") {
					t.Error("unexpected separate remote command")
					return "", 99
				}
				parts := strings.Split(cmd, "'")
				if len(parts) < 3 || filepath.Dir(parts[1]) != cfg.CertDir || !generationName.MatchString(filepath.Base(parts[1])) || parts[1] == oldDir {
					t.Error("unexpected staging location")
					return "", 99
				}
				dir := parts[1]
				if tc.preexisting {
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Error("could not set up existing directory")
						return "", 99
					}
					for file, content := range map[string]string{ownerMarker: tc.marker, "unrelated": "foreign file"} {
						if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0600); err != nil {
							t.Error("could not set up existing file")
							return "", 99
						}
					}
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				out, shellErr := exec.CommandContext(ctx, "sh", "-c", tc.setup+cmd).CombinedOutput()
				if tc.drop {
					if shellErr != nil {
						t.Error("lost-ack fixture did not create the directory and marker")
					}
					return sshxtest.Drop, 0
				}
				var exit *exec.ExitError
				if !errors.As(shellErr, &exit) {
					t.Error("marker or mkdir fixture did not fail")
					return "", 99
				}
				return string(out), uint32(exit.ExitCode())
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			checkPrepublishError(t, err, "create staged certificate directory", nil, tc.status, false)
			if strings.Contains(err.Error(), root) || strings.Contains(devmsg.Safe(err), root) ||
				!strings.Contains(devmsg.Safe(err), "staging directory may remain") {
				t.Fatal("staging diagnostic leaked a path or lost the retention guidance")
			}
			if tc.drop {
				var missing *ssh.ExitMissingError
				if !errors.As(err, &missing) && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, syscall.ECONNRESET) {
					t.Fatal("lost staging acknowledgement classification")
				}
			}
			calls := s.Execs()
			if uploads != 0 || len(calls) != 2 {
				t.Fatal("failed staging reached uploads, publish or a separate cleanup command")
			}
			// Read the recorded command after the SSH call has completed.
			dir := strings.Split(calls[1].Cmd, "'")[1]
			if tc.retained {
				if info, err := os.Stat(dir); err != nil || !info.IsDir() {
					t.Fatal("expected a retained staging directory")
				}
				marker := tc.marker
				if tc.drop {
					marker = cfg.ConfigFile + "\n"
				}
				data, err := os.ReadFile(filepath.Join(dir, ownerMarker))
				if marker == "" {
					if !os.IsNotExist(err) {
						t.Fatal("marker removal was not confirmed")
					}
				} else if err != nil || string(data) != marker {
					t.Fatal("wrong retained marker contents")
				}
			} else if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatal("failed staging left a directory despite successful bounded cleanup")
			}
			if tc.preexisting {
				if data, err := os.ReadFile(filepath.Join(dir, "unrelated")); err != nil || string(data) != "foreign file" {
					t.Fatal("preexisting file was changed")
				}
			}
			for file, want := range map[string]string{
				cfg.ConfigFile:                     old,
				filepath.Join(oldDir, ownerMarker): cfg.ConfigFile + "\n",
				filepath.Join(oldDir, "key.pem"):   "synthetic prior key",
				filepath.Join(oldDir, "chain.pem"): "synthetic prior chain",
			} {
				if data, err := os.ReadFile(file); err != nil || string(data) != want {
					t.Fatal("prior configuration or generation changed")
				}
			}
		})
	}
}
