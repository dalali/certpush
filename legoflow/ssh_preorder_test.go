package legoflow

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush/devices/sshdev"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/go-acme/lego/v4/acme"
)

// A real SSH provider talks only to the in-process SSH fixture. Only the
// backup, lock read and (when recovering at install) lock lifecycle commands
// may run against synthetic files; an upload/write/reload fails immediately.
func preOrderSSH(t *testing.T, certPath, keyPath, combinedPath, chainPath string) (*sshdev.Device, *sshxtest.Server) {
	t.Helper()
	srv := sshxtest.Start(t)
	const remoteLock = "/tmp/.certpush-ssh-install"
	localLock := filepath.Join(t.TempDir(), "ssh-host-lock")
	srv.OnExec = func(cmd, stdin string) (string, uint32) {
		if cmd == "hostname -s 2>/dev/null || hostname" && stdin == "" {
			return "FixtureHost\n", 0
		}
		lockCommand := strings.Contains(cmd, remoteLock) &&
			(strings.HasPrefix(cmd, "if [ -e ") || strings.HasPrefix(cmd, "umask 077; if mkdir ") || (strings.HasPrefix(cmd, "[ -d '"+remoteLock+"' ]") && strings.Contains(cmd, " && rm -f ") && strings.Contains(cmd, " && rmdir ")))
		if !(lockCommand || strings.HasPrefix(cmd, "for backup in ")) || stdin != "" {
			t.Error("unexpected device mutation or command")
			return "", 1
		}
		cmd = strings.ReplaceAll(cmd, remoteLock, localLock)
		c := exec.Command("sh", "-c", cmd)
		if err := c.Run(); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return "", uint32(exit.ExitCode())
			}
			t.Error("could not run the synthetic backup check")
			return "", 1
		}
		return "", 0
	}
	dev, err := sshdev.New(sshdev.Config{
		Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: certPath, KeyPath: keyPath, CombinedPath: combinedPath, ChainPath: chainPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	return dev, srv
}

func TestRunSSHRecoveryPrecedesOrder(t *testing.T) {
	for _, tc := range []struct {
		name              string
		checks            int
		force, due        bool
		cert, key, bundle string
		recovery          string
	}{
		{name: "forced fixed paths", force: true, due: true, cert: "leaf.pem", key: "key.pem", recovery: "key.pem.certpush-old", checks: 2},
		{name: "due later DNS candidate", due: true, cert: "{domain}.pem", key: "{domain}.key", recovery: "second.example.test.pem.certpush-old", checks: 2},
		{name: "forced hostname bundle", force: true, due: true, bundle: "{hostname}.pem", recovery: "FixtureHost.pem.certpush-old", checks: 3},
		{name: "not due despite recovery", cert: "leaf.pem", key: "key.pem", recovery: "key.pem.certpush-old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := func(name string) string {
				if name == "" {
					return ""
				}
				return filepath.Join(dir, name)
			}
			const preserved = "fixture recovery material"
			if err := os.WriteFile(path(tc.recovery), []byte(preserved), 0600); err != nil {
				t.Fatal(err)
			}
			dev, srv := preOrderSSH(t, path(tc.cert), path(tc.key), path(tc.bundle), "")
			var live []byte
			h := newHarness(t, func() []byte { return live })
			o := h.opts()
			o.Force = tc.force
			o.Domains = []string{"first.example.test", "second.example.test"}
			_, live = h.ca.issue(t, t0.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
			if tc.due {
				h.acme.ari = window(t0.Add(-time.Hour), t0.Add(-time.Minute))
			}
			res, err := Run(t.Context(), dev, o)
			if tc.due {
				if err == nil || !strings.Contains(err.Error(), "recovery copies already present") || !strings.Contains(err.Error(), "no certificate was ordered") || strings.Contains(err.Error(), preserved) {
					t.Fatalf("expected safe pre-order refusal, got %v", err)
				}
			} else if err != nil || !strings.Contains(res.Reason, "not due") {
				t.Fatalf("expected normal no-op, got %+v (%v)", res, err)
			}
			if len(h.acme.orders) != 0 || len(srv.Execs()) != tc.checks {
				t.Fatalf("unexpected CA order or device command count: %d / %d", len(h.acme.orders), len(srv.Execs()))
			}
			if got, err := os.ReadFile(path(tc.recovery)); err != nil || !bytes.Equal(got, []byte(preserved)) {
				t.Fatal("recovery file was changed")
			}
		})
	}
}

func TestRunSSHRecoveryCheckRepeatsBeforeARIFallback(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	dev, srv := preOrderSSH(t, filepath.Join(dir, "leaf.pem"), key, "", "")
	var live []byte
	h := newHarness(t, func() []byte { return live })
	o := h.opts()
	_, live = h.ca.issue(t, t0.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	h.acme.ari = window(t0.Add(-time.Hour), t0.Add(-time.Minute))
	h.acme.errs = []error{&acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "cannot replace a certificate from another account", HTTPStatus: 400}}
	h.acme.beforeOrder = func() {
		if err := os.WriteFile(key+".certpush-old", []byte("fixture backup appeared"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Run(t.Context(), dev, o); err == nil || !strings.Contains(err.Error(), "not ordered again") || !strings.Contains(err.Error(), "recovery copies already present") {
		t.Fatalf("expected recovery check to prevent the fallback order, got %v", err)
	}
	if len(h.acme.orders) != 1 || len(srv.Execs()) != 4 {
		t.Fatalf("expected one refused order and two pairs of read-only checks, got %d / %d", len(h.acme.orders), len(srv.Execs()))
	}
}

func TestRunSSHStillChecksRecoveryAtInstall(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	dev, srv := preOrderSSH(t, filepath.Join(dir, "leaf.pem"), key, "", "")
	h := newHarness(t, func() []byte { return nil })
	o := h.opts()
	o.Force = true
	const recovery = "fixture backup appeared"
	h.acme.beforeOrder = func() {
		if err := os.WriteFile(key+".certpush-old", []byte(recovery), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Run(t.Context(), dev, o); err == nil || !strings.Contains(err.Error(), "a new certificate was issued") || !strings.Contains(err.Error(), "recovery copies already present") {
		t.Fatal("backup that appeared after pre-order check did not stop installation")
	}
	if len(h.acme.orders) != 1 || len(srv.Execs()) != 5 {
		t.Fatal("unexpected order or device command count")
	}
	if got, err := os.ReadFile(key + ".certpush-old"); err != nil || !bytes.Equal(got, []byte(recovery)) {
		t.Fatal("recovery file was changed")
	}
}

func TestRunSSHPreOrderDoesNotEchoRemoteHostname(t *testing.T) {
	for _, tc := range []struct {
		name, remoteName, want string
		commands               int
	}{
		{"valid name with backup", "fixture-remote-hostname", "recovery copies already present", 3},
		{"invalid multiline name", "fixture-remote-hostname\nfixture-second-output-line", "read host name: invalid path component", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			const material = "fixture backup"
			backup := filepath.Join(dir, tc.remoteName+".pem.certpush-old")
			if err := os.WriteFile(backup, []byte(material), 0600); err != nil {
				t.Fatal(err)
			}
			dev, srv := preOrderSSH(t, "", "", filepath.Join(dir, "{hostname}.pem"), "")
			execCheck := srv.OnExec
			srv.OnExec = func(cmd, stdin string) (string, uint32) {
				if cmd == "hostname -s 2>/dev/null || hostname" && stdin == "" {
					return tc.remoteName + "\n", 0
				}
				return execCheck(cmd, stdin)
			}
			h := newHarness(t, func() []byte { return nil })
			o := h.opts()
			o.Force = true
			_, err := Run(t.Context(), dev, o)
			if err == nil || !strings.Contains(err.Error(), tc.want) ||
				strings.Contains(err.Error(), "fixture-remote-hostname") || strings.Contains(err.Error(), "fixture-second-output-line") {
				t.Fatal("pre-order check did not safely handle the remote hostname")
			}
			if len(h.acme.orders) != 0 || len(srv.Execs()) != tc.commands {
				t.Fatal("unexpected order or device command count")
			}
			if tc.commands == 2 && !strings.HasPrefix(srv.Execs()[1].Cmd, "hostname ") {
				t.Fatal("invalid hostname allowed a recovery pathname access")
			}
			if got, err := os.ReadFile(backup); err != nil || !bytes.Equal(got, []byte(material)) {
				t.Fatal("hostname-derived recovery material was altered")
			}
		})
	}
}

func TestRunSSHInstallLockPrecedesACMEOrder(t *testing.T) {
	for _, mode := range []string{"forced", "ARI fallback", "appeared during order"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			dev, srv := preOrderSSH(t, filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "key.pem"), "", "")
			var live []byte
			h := newHarness(t, func() []byte { return live })
			o := h.opts()
			o.Force = mode != "ARI fallback"
			var locked atomic.Bool
			locked.Store(mode == "forced")
			if mode != "forced" {
				h.acme.beforeOrder = func() { locked.Store(true) }
			}
			if mode == "ARI fallback" {
				_, live = h.ca.issue(t, t0.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
				h.acme.ari = window(t0.Add(-time.Hour), t0.Add(-time.Minute))
				h.acme.errs = []error{&acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "cannot replace a certificate from another account", HTTPStatus: 400}}
			}
			base := srv.OnExec
			srv.OnExec = func(cmd, stdin string) (string, uint32) {
				if locked.Load() && strings.Contains(cmd, "/tmp/.certpush-ssh-install") {
					if stdin != "" {
						t.Error("unexpected staging")
					}
					return "", 28
				}
				return base(cmd, stdin)
			}
			want := "no certificate was ordered"
			wantOrders, wantCommands := 0, 1
			if mode == "ARI fallback" {
				want, wantOrders, wantCommands = "not ordered again", 1, 3
			} else if mode == "appeared during order" {
				want, wantOrders, wantCommands = "a new certificate was issued", 1, 3
			}
			if _, err := Run(t.Context(), dev, o); err == nil || !strings.Contains(err.Error(), "another install is running or requires recovery") || !strings.Contains(err.Error(), want) {
				t.Fatalf("lock did not prevent the next mutation: %v", err)
			}
			if len(h.acme.orders) != wantOrders || len(srv.Execs()) != wantCommands {
				t.Fatalf("unexpected order or device command count: %d / %d", len(h.acme.orders), len(srv.Execs()))
			}
		})
	}
}
