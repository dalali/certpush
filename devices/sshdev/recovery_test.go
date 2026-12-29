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
	// output is everything the commands printed, in order.
	output strings.Builder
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
		h.mu.Lock()
		h.output.WriteString(out.String())
		h.mu.Unlock()
		if after {
			return sshxtest.Drop, 0
		}
		return out.String(), code
	}
	return h
}

func (h *shellHost) path(name string) string { return filepath.Join(h.dir, name) }

// printed is everything the commands run on the host printed so far.
func (h *shellHost) printed() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.output.String()
}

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
	stepPreflight = iota
	stepUploadKey
	stepUploadCert
	stepBackup
	stepWriteKey
	stepWriteCert
	stepReload
	stepRemoveCopies
)

// A connection lost at any step leaves the old key and certificate in place,
// and removes the temporary files. A backup command whose reply is lost
// conservatively preserves copies, even though no active file changed.
func TestInstallConnectionLostCleansUpOverNewConnection(t *testing.T) {
	for step := stepPreflight; step <= stepRemoveCopies; step++ {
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
				wantLeft := 0
				if step == stepBackup && after {
					wantLeft = 2
					if h.read(t, "key.pem"+oldSuffix) != "OLD KEY\n" || h.read(t, "cert.pem"+oldSuffix) != "OLD CERT\n" {
						t.Fatal("unconfirmed backups were not preserved")
					}
				}
				if left := h.leftovers(t); len(left) != wantLeft {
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

func TestInstallRetryPreservesUnresolvedBackups(t *testing.T) {
	h := startShellHost(t)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	h.write(t, "unrelated.pem"+oldSuffix, "OTHER RUN")
	h.drop = func(n int) (bool, bool) { return n >= stepWriteCert, false }
	d := h.device(t, "true")
	if err := d.Install(t.Context(), newPair); err == nil || !strings.Contains(err.Error(), "putting the old files back was not confirmed") {
		t.Fatalf("expected unresolved rollback, got %v", err)
	}
	if h.read(t, "key.pem") != "NEW KEY\n" || h.read(t, "cert.pem") != "OLD CERT\n" {
		t.Fatal("fixture did not partially deploy the new pair")
	}
	h.mu.Lock()
	h.drop = nil
	h.mu.Unlock()
	before := len(h.srv.Execs())
	err := d.Install(t.Context(), newPair)
	if err == nil || !strings.Contains(err.Error(), "recovery copies already present; no files changed") {
		t.Fatalf("retry did not stop, got %v", err)
	}
	if len(h.srv.Execs()) != before+1 ||
		h.read(t, "key.pem") != "NEW KEY\n" || h.read(t, "cert.pem") != "OLD CERT\n" ||
		h.read(t, "key.pem"+oldSuffix) != "OLD KEY\n" || h.read(t, "cert.pem"+oldSuffix) != "OLD CERT\n" ||
		h.read(t, "unrelated.pem"+oldSuffix) != "OTHER RUN" {
		t.Fatal("retry changed active files or recovery data")
	}
}

func TestInstallPreflightChecksAllConfiguredRecoveryPaths(t *testing.T) {
	for _, target := range []string{"key.pem", "cert.pem", "combined.pem", "chain.pem"} {
		t.Run(target, func(t *testing.T) {
			h := startShellHost(t)
			stale := target + oldSuffix
			// A dangling backup symlink still occupies the recovery path.
			if err := os.Symlink(h.path("missing-recovery"), h.path(stale)); err != nil {
				t.Fatal(err)
			}
			d, err := New(Config{
				Host: h.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
				CertPath: h.path("cert.pem"), KeyPath: h.path("key.pem"),
				CombinedPath: h.path("combined.pem"), ChainPath: h.path("chain.pem"),
			})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), newPair) // No chain is uploaded this run.
			if err == nil || !strings.Contains(err.Error(), "recovery copies already present") {
				t.Fatalf("ignored %s: %v", stale, err)
			}
			if len(h.srv.Execs()) != 1 || len(h.leftovers(t)) != 1 {
				t.Fatal("staged or removed files during recovery preflight")
			}
			if dst, err := os.Readlink(h.path(stale)); err != nil || dst != h.path("missing-recovery") {
				t.Fatal("recovery link was changed")
			}
		})
	}
}

func TestInstallLateRecoveryCopyIsNotRemoved(t *testing.T) {
	h := startShellHost(t)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	base := h.srv.OnExec
	h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
		if strings.HasPrefix(cmd, "for f in ") {
			h.write(t, "cert.pem"+oldSuffix, "LATE RECOVERY")
		}
		return base(cmd, stdin)
	}
	err := h.device(t, "true").Install(t.Context(), newPair)
	if err == nil || !strings.Contains(err.Error(), "recovery copies, if any, were preserved") {
		t.Fatalf("expected a guarded backup failure, got %v", err)
	}
	if h.read(t, "cert.pem") != "OLD CERT\n" || h.read(t, "key.pem") != "OLD KEY\n" ||
		h.read(t, "cert.pem"+oldSuffix) != "LATE RECOVERY" || len(h.leftovers(t)) != 1 {
		t.Fatal("backup collision changed files, removed recovery data, or left staging")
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

// layout says which targets exist before an install.
type layout struct {
	name      string
	key, cert bool
}

var layouts = []layout{
	{"both existed", true, true},
	{"neither existed", false, false},
	{"key only", true, false},
	{"cert only", false, true},
}

func (l layout) prepare(t *testing.T, h *shellHost) {
	t.Helper()
	if l.key {
		h.write(t, "key.pem", "OLD KEY\n")
	}
	if l.cert {
		h.write(t, "cert.pem", "OLD CERT\n")
	}
}

// before is what a target held before the install.
func (l layout) before(name string) string {
	switch {
	case name == "key.pem" && l.key:
		return "OLD KEY\n"
	case name == "cert.pem" && l.cert:
		return "OLD CERT\n"
	}
	return "(missing)"
}

// checkOutcome checks what an install left on the host against what its
// error says. An install that worked leaves the new files; an error that
// says the old files are back (or were never touched) leaves exactly the
// old ones; an error that says putting them back wasn't confirmed still
// leaves each old file's content in its target or in its copy. Every
// temporary file or copy left behind is named in the error.
func checkOutcome(t *testing.T, h *shellHost, l layout, err error) {
	t.Helper()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	key, cert := h.read(t, "key.pem"), h.read(t, "cert.pem")
	isNew := key == "NEW KEY\n" && cert == "NEW CERT\n"
	isOld := key == l.before("key.pem") && cert == l.before("cert.pem")
	for _, left := range h.leftovers(t) {
		if err == nil || !strings.Contains(msg, h.path(left)) {
			t.Fatalf("%s left behind and not named in the error: %v", left, err)
		}
	}
	switch {
	case err == nil:
		if !isNew {
			t.Fatalf("no error, but key %q, cert %q", key, cert)
		}
	case strings.Contains(msg, "the new files are in place"):
		if !isNew {
			t.Fatalf("%v, but key %q, cert %q", err, key, cert)
		}
	case strings.Contains(msg, "putting the old files back was not confirmed"):
		for _, name := range []string{"key.pem", "cert.pem"} {
			if old := l.before(name); old != "(missing)" && h.read(t, name) != old && h.read(t, name+oldSuffix) != old {
				t.Fatalf("the old %s is gone from both its place and its copy: %v", name, err)
			}
		}
	default:
		if !strings.Contains(msg, "old files put back") && !strings.Contains(msg, "old files left in place") {
			t.Fatalf("the error doesn't say where the old files are: %v", err)
		}
		if !isOld {
			t.Fatalf("%v, but key %q, cert %q", err, key, cert)
		}
	}
}

// commandCount runs an install with nothing lost and counts its commands.
func commandCount(t *testing.T, l layout, reload string) int {
	t.Helper()
	h := startShellHost(t)
	l.prepare(t, h)
	_ = h.device(t, reload).Install(context.Background(), newPair)
	return h.n
}

// Every command of an install, the clean-up after a failed write or reload
// included, is cut once before it runs and once after it ran (its answer
// lost), for targets that existed and ones that didn't. A single lost
// connection is always cleaned up over a new one, so nothing is left
// unconfirmed, and what is on the host matches the error.
func TestInstallLostConnectionAtEveryStep(t *testing.T) {
	for _, reload := range []string{"true", "echo 'fake: restart refused' >&2; exit 3"} {
		for _, l := range layouts {
			total := commandCount(t, l, reload)
			for n := 0; n < total; n++ {
				for _, after := range []bool{false, true} {
					t.Run(fmt.Sprintf("reload=%s/%s/cmd%d/after=%t", reload[:4], l.name, n, after), func(t *testing.T) {
						h := startShellHost(t)
						l.prepare(t, h)
						h.drop = func(i int) (bool, bool) { return i == n && !after, i == n && after }
						err := h.device(t, reload).Install(context.Background(), newPair)
						if err != nil && strings.Contains(err.Error(), "not confirmed") {
							t.Fatalf("one lost connection should be cleaned up over a new one: %v", err)
						}
						if reload != "true" && err == nil {
							t.Fatal("a failed reload was not reported")
						}
						checkOutcome(t, h, l, err)
					})
				}
			}
		}
	}
}

// Two commands in a row lost (a step and its retry over a new connection,
// or a step and the clean-up after it), before or after they ran: what is
// on the host still matches the error, and no old file is lost.
func TestInstallTwoLostConnectionsInARow(t *testing.T) {
	for _, reload := range []string{"true", "exit 3"} {
		for _, l := range layouts {
			total := commandCount(t, l, reload)
			for n := 0; n < total; n++ {
				for _, after := range []bool{false, true} {
					t.Run(fmt.Sprintf("reload=%s/%s/cmd%d/after=%t", reload, l.name, n, after), func(t *testing.T) {
						h := startShellHost(t)
						l.prepare(t, h)
						lost := func(i int) bool { return i == n || i == n+1 }
						h.drop = func(i int) (bool, bool) { return lost(i) && !after, lost(i) && after }
						err := h.device(t, reload).Install(context.Background(), newPair)
						if reload != "true" && err == nil {
							t.Fatal("a failed reload was not reported")
						}
						checkOutcome(t, h, l, err)
					})
				}
			}
		}
	}
}

// The commands after a failed reload: the old files go back, then, as a
// separate step, the copies are removed.
const (
	stepRestoreAfterReload       = stepReload + 1
	stepRemoveCopiesAfterRestore = stepReload + 2
)

// The answer to putting the old files back is lost after it ran: the retry
// over a new connection finds the copies still there (or, for a file that
// didn't exist, removes it again), so the old key and certificate are in
// place, and the error says so truthfully.
func TestReloadFailedRestoreAnswerLost(t *testing.T) {
	for _, l := range layouts {
		t.Run(l.name, func(t *testing.T) {
			h := startShellHost(t)
			l.prepare(t, h)
			h.drop = func(n int) (bool, bool) { return false, n == stepRestoreAfterReload }
			err := h.device(t, "exit 3").Install(context.Background(), newPair)
			if err == nil || !strings.Contains(err.Error(), "ssh: reload: old files put back") || strings.Contains(err.Error(), "not confirmed") {
				t.Fatalf("got %v", err)
			}
			for _, name := range []string{"key.pem", "cert.pem"} {
				if got := h.read(t, name); got != l.before(name) {
					t.Fatalf("%s: got %q, want %q (%v)", name, got, l.before(name), err)
				}
			}
			if left := h.leftovers(t); len(left) != 0 {
				t.Fatalf("left behind: %v", left)
			}
		})
	}
}

// Both tries of putting the old files back ran but their answers were lost:
// the error can't confirm it, yet the old files are back and their copies
// are kept for a person to check.
func TestReloadFailedRestoreAnswerLostTwice(t *testing.T) {
	for _, l := range layouts {
		t.Run(l.name, func(t *testing.T) {
			h := startShellHost(t)
			l.prepare(t, h)
			h.drop = func(n int) (bool, bool) {
				return false, n == stepRestoreAfterReload || n == stepRestoreAfterReload+1
			}
			err := h.device(t, "exit 3").Install(context.Background(), newPair)
			if err == nil || !strings.Contains(err.Error(), "putting the old files back was not confirmed") {
				t.Fatalf("got %v", err)
			}
			for _, name := range []string{"key.pem", "cert.pem"} {
				if got := h.read(t, name); got != l.before(name) {
					t.Fatalf("%s: got %q, want %q (%v)", name, got, l.before(name), err)
				}
				if old := l.before(name); old != "(missing)" && h.read(t, name+oldSuffix) != old {
					t.Fatalf("the copy of %s was not kept", name)
				}
			}
		})
	}
}

// The answer to removing the copies after a restore is lost: once, the
// retry removes them; twice, the error names them, and the old files are
// back either way.
func TestReloadFailedCopyRemovalAnswerLost(t *testing.T) {
	for _, twice := range []bool{false, true} {
		for _, l := range layouts {
			t.Run(fmt.Sprintf("%s/twice=%t", l.name, twice), func(t *testing.T) {
				h := startShellHost(t)
				l.prepare(t, h)
				h.drop = func(n int) (bool, bool) {
					return false, n == stepRemoveCopiesAfterRestore || twice && n == stepRemoveCopiesAfterRestore+1
				}
				err := h.device(t, "exit 3").Install(context.Background(), newPair)
				if err == nil || !strings.Contains(err.Error(), "ssh: reload: old files put back") {
					t.Fatalf("got %v", err)
				}
				for _, name := range []string{"key.pem", "cert.pem"} {
					if got := h.read(t, name); got != l.before(name) {
						t.Fatalf("%s: got %q, want %q (%v)", name, got, l.before(name), err)
					}
				}
				left := h.leftovers(t)
				if !twice && (len(left) != 0 || strings.Contains(err.Error(), "not confirmed")) {
					t.Fatalf("left %v (%v)", left, err)
				}
				if twice && (!strings.Contains(err.Error(), "removing the copies of the old files was not confirmed") ||
					!strings.Contains(err.Error(), h.path("key.pem")+oldSuffix)) {
					t.Fatalf("got %v", err)
				}
			})
		}
	}
}

// The copy step's reply is lost after the copies were made: the targets
// were never touched, the temporary files go, and the copies are preserved.
func TestBackupAnswerLost(t *testing.T) {
	for _, l := range layouts {
		t.Run(l.name, func(t *testing.T) {
			h := startShellHost(t)
			l.prepare(t, h)
			h.drop = func(n int) (bool, bool) { return false, n == stepBackup }
			err := h.device(t, "true").Install(context.Background(), newPair)
			if err == nil || !strings.Contains(err.Error(), "ssh: old files left in place") || !strings.Contains(err.Error(), "recovery copies, if any, were preserved") {
				t.Fatalf("got %v", err)
			}
			for _, name := range []string{"key.pem", "cert.pem"} {
				want := l.before(name)
				if h.read(t, name) != want || h.read(t, name+oldSuffix) != want || h.read(t, name+tmpSuffix) != "(missing)" {
					t.Fatal("backup reply loss failed to preserve active/backup files or clean staging")
				}
			}
		})
	}
}

func TestStaleCopyWithoutTargetStopsBeforeStaging(t *testing.T) {
	h := startShellHost(t)
	h.write(t, "key.pem", "OLD KEY\n")
	h.write(t, "cert.pem"+oldSuffix, "STALE CERT\n")
	err := h.device(t, "exit 3").Install(t.Context(), newPair)
	if err == nil || !strings.Contains(err.Error(), "recovery copies already present") ||
		h.read(t, "cert.pem") != "(missing)" || h.read(t, "key.pem") != "OLD KEY\n" ||
		h.read(t, "cert.pem"+oldSuffix) != "STALE CERT\n" || len(h.leftovers(t)) != 1 || len(h.srv.Execs()) != 1 {
		t.Fatalf("stale copy without active target was not preserved, got %v", err)
	}
}

// A target that existed but whose copy is gone can't be shown to be back,
// so the restore fails and leaves that target alone; the other files are
// still put back, and one that didn't exist is removed.
func TestRestoreCmdMissingCopyFails(t *testing.T) {
	dir := t.TempDir()
	key, cert, chain := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem"), filepath.Join(dir, "chain.pem")
	files := []upload{{"key", key, nil, true}, {"certificate", cert, nil, false}, {"chain", chain, nil, false}}
	for p, v := range map[string]string{key: "NEW KEY\n", cert: "NEW CERT\n", chain: "NEW CHAIN\n", chain + oldSuffix: "OLD CHAIN\n"} {
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := restoreCmd(files, []bool{true, false, true})
	if err := exec.Command("sh", "-c", cmd).Run(); err == nil {
		t.Fatal("restore succeeded although the key's copy is missing")
	}
	if b, _ := os.ReadFile(key); string(b) != "NEW KEY\n" {
		t.Fatalf("key changed: %q", b)
	}
	if _, err := os.Stat(cert); !os.IsNotExist(err) {
		t.Fatalf("a target that didn't exist before stayed: %v", err)
	}
	if b, _ := os.ReadFile(chain); string(b) != "OLD CHAIN\n" {
		t.Fatalf("the chain wasn't put back: %q", b)
	}
	if b, _ := os.ReadFile(chain + oldSuffix); string(b) != "OLD CHAIN\n" {
		t.Fatal("the restore removed a copy")
	}
	// With every copy there, the same command succeeds, also a second time.
	os.WriteFile(key+oldSuffix, []byte("OLD KEY\n"), 0o600)
	for i := 0; i < 2; i++ {
		if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
			t.Fatalf("run %d: %v: %s", i+1, err, out)
		}
	}
	if b, _ := os.ReadFile(key); string(b) != "OLD KEY\n" {
		t.Fatalf("key: %q", b)
	}
}
