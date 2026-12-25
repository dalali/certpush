package sshdev

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// shellHost is a fake host whose commands run in a local shell, on files in
// a temporary folder, so a test sees the files an install leaves behind.
// drop decides, for the n-th command (from 0), whether the connection is cut
// before the command runs, after it ran (the reply is lost), or not at all.
type shellHost struct {
	srv  *sshxtest.Server
	dir  string
	mu   sync.Mutex
	n    int
	drop func(n int) (before, after bool)
}

func startShellHost(t *testing.T) *shellHost {
	t.Helper()
	h := &shellHost{srv: sshxtest.Start(t), dir: t.TempDir()}
	h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
		h.mu.Lock()
		n := h.n
		h.n++
		drop := h.drop
		h.mu.Unlock()
		var before, after bool
		if drop != nil {
			before, after = drop(n)
		}
		if before {
			return sshxtest.Drop, 0
		}
		c := exec.Command("sh", "-c", cmd)
		c.Stdin = strings.NewReader(stdin)
		var out bytes.Buffer
		c.Stdout, c.Stderr = &out, &out
		code := uint32(0)
		if err := c.Run(); err != nil {
			var x *exec.ExitError
			if !errors.As(err, &x) {
				return "fake: " + err.Error(), 1
			}
			code = uint32(x.ExitCode())
		}
		if after {
			return sshxtest.Drop, 0
		}
		return out.String(), code
	}
	return h
}

func (h *shellHost) path(name string) string { return filepath.Join(h.dir, name) }

func (h *shellHost) write(t *testing.T, name, data string) {
	t.Helper()
	if err := os.WriteFile(h.path(name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *shellHost) read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(h.path(name))
	if err != nil {
		return "(missing)"
	}
	return string(b)
}

// leftovers lists the temporary files and copies left in the folder.
func (h *shellHost) leftovers(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), tmpSuffix) || strings.HasSuffix(e.Name(), oldSuffix) {
			out = append(out, e.Name())
		}
	}
	return out
}

func (h *shellHost) device(t *testing.T, reload string) *Device {
	t.Helper()
	d, err := New(Config{Host: h.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: h.path("cert.pem"), KeyPath: h.path("key.pem"), ReloadCmd: reload})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

var newPair = certpush.Certificate{CertPEM: []byte("NEW CERT\n"), KeyPEM: []byte("NEW KEY\n")}

// The commands of an install with a key and a certificate, in order.
const (
	stepUploadKey = iota
	stepUploadCert
	stepBackup
	stepWriteKey
	stepWriteCert
	stepReload
	stepRemoveCopies
)

// A connection lost at any step leaves the old key and certificate in place,
// with no temporary files or copies, because the clean-up runs over a new
// connection; and the error says so only when that is confirmed.
func TestInstallConnectionLostCleansUpOverNewConnection(t *testing.T) {
	for step := stepUploadKey; step <= stepRemoveCopies; step++ {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("step%d/after=%t", step, after), func(t *testing.T) {
				h := startShellHost(t)
				h.write(t, "cert.pem", "OLD CERT\n")
				h.write(t, "key.pem", "OLD KEY\n")
				h.drop = func(n int) (bool, bool) { return n == step && !after, n == step && after }
				d := h.device(t, "true")
				err := d.Install(context.Background(), newPair)
				if step == stepRemoveCopies {
					// The install itself is done; the copies go over a new connection.
					if err != nil || h.read(t, "cert.pem") != "NEW CERT\n" || h.read(t, "key.pem") != "NEW KEY\n" {
						t.Fatalf("err %v, cert %q, key %q", err, h.read(t, "cert.pem"), h.read(t, "key.pem"))
					}
				} else {
					if err == nil {
						t.Fatal("a lost connection was not reported")
					}
					if strings.Contains(err.Error(), "not confirmed") {
						t.Fatalf("the clean-up over a new connection should be confirmed: %v", err)
					}
					if c, k := h.read(t, "cert.pem"), h.read(t, "key.pem"); c != "OLD CERT\n" || k != "OLD KEY\n" {
						t.Fatalf("old files not in place: cert %q, key %q (%v)", c, k, err)
					}
				}
				if left := h.leftovers(t); len(left) != 0 {
					t.Fatalf("left behind: %v (%v)", left, err)
				}
			})
		}
	}
}

// When the new connection fails too, the error says that the old files were
// not confirmed as put back, and the copies stay for a person to use.
func TestInstallConnectionLostAndCleanupFailsSaysNotConfirmed(t *testing.T) {
	h := startShellHost(t)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	h.drop = func(n int) (bool, bool) { return n >= stepWriteCert, false }
	err := h.device(t, "true").Install(context.Background(), newPair)
	if err == nil || !strings.Contains(err.Error(), "putting the old files back was not confirmed") ||
		strings.Contains(err.Error(), "(old files put back)") {
		t.Fatalf("got %v", err)
	}
	if h.read(t, "key.pem"+oldSuffix) != "OLD KEY\n" {
		t.Fatal("the copy of the old key was not kept")
	}

	// Lost during an upload, with no new connection: the temporary files
	// are named.
	h = startShellHost(t)
	h.drop = func(n int) (bool, bool) { return n >= stepUploadCert, false }
	err = h.device(t, "true").Install(context.Background(), newPair)
	if err == nil || !strings.Contains(err.Error(), "removing the temporary files was not confirmed") ||
		!strings.Contains(err.Error(), h.path("key.pem")+tmpSuffix) {
		t.Fatalf("got %v", err)
	}
}

// A failed reload puts the old files back and removes the copies, so the
// service doesn't pick up the new files at its next restart.
func TestInstallReloadFailurePutsOldFilesBack(t *testing.T) {
	h := startShellHost(t)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	err := h.device(t, "echo 'fake: refused' >&2; exit 3").Install(context.Background(), newPair)
	if err == nil || !strings.Contains(err.Error(), "ssh: reload: old files put back") {
		t.Fatalf("got %v", err)
	}
	if c, k := h.read(t, "cert.pem"), h.read(t, "key.pem"); c != "OLD CERT\n" || k != "OLD KEY\n" {
		t.Fatalf("old files not put back: cert %q, key %q", c, k)
	}
	if left := h.leftovers(t); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}

	// A file that didn't exist before is removed again.
	h = startShellHost(t)
	err = h.device(t, "exit 1").Install(context.Background(), newPair)
	if err == nil || h.read(t, "cert.pem") != "(missing)" || h.read(t, "key.pem") != "(missing)" {
		t.Fatalf("new files stayed after a failed reload: %v", err)
	}

	// A good reload keeps the new files and removes the copies.
	h = startShellHost(t)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	if err := h.device(t, "true").Install(context.Background(), newPair); err != nil {
		t.Fatal(err)
	}
	if h.read(t, "cert.pem") != "NEW CERT\n" || len(h.leftovers(t)) != 0 {
		t.Fatalf("cert %q, left %v", h.read(t, "cert.pem"), h.leftovers(t))
	}
}
