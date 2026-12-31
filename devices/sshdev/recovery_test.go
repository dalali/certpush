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
	"github.com/dalali/certpush/internal/devmsg"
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
		c := exec.Command("sh", "-c", strings.ReplaceAll(cmd, installLockDir, h.path("install-lock")))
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
	stepAcquire = iota
	stepPreflight
	stepUploadKey
	stepUploadCert
	stepBackup
	stepWriteKey
	stepWriteCert
	stepReload
	stepRemoveCopies
)

func TestInstallRetryPreservesUnresolvedBackups(t *testing.T) {
	h := startShellHost(t)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	h.write(t, "unrelated.pem"+oldSuffix, "OTHER RUN")
	h.drop = func(n int) (bool, bool) { return n >= stepWriteCert, false }
	d := h.device(t, "true")
	if err := d.Install(t.Context(), newPair); err == nil || !strings.Contains(err.Error(), "remote outcome not confirmed") {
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
	if err == nil || !strings.Contains(err.Error(), "another install is running or requires recovery") {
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
			if len(h.srv.Execs()) != 3 || len(h.leftovers(t)) != 1 {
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

// checkInterrupted asserts that the ambiguous stop is surfaced, and no
// potentially still-running operation is replayed or rolled back.
func checkInterrupted(t *testing.T, h *shellHost, l layout, step int, after bool, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "install lock") {
		t.Fatalf("missing lock recovery guidance: %v", err)
	}
	if n := len(h.srv.Execs()); n > step+2 {
		t.Fatalf("sent %d commands after interruption at %d", n, step)
	}
	for _, name := range []string{"key.pem", "cert.pem"} {
		old := l.before(name)
		if step <= stepBackup && h.read(t, name) != old {
			t.Fatalf("%s touched before deployment: %v", name, err)
		}
		// Once replacements start, and before confirmed cleanup, preserve
		// the original active bytes or a backup containing them.
		if old != "(missing)" && step < stepRemoveCopies && h.read(t, name) != old && h.read(t, name+oldSuffix) != old {
			t.Fatalf("lost previous %s: %v", name, err)
		}
	}
	if step == stepAcquire && !after {
		return
	}
	if _, statErr := os.Stat(h.path("install-lock")); statErr != nil && !strings.Contains(err.Error(), "releasing the install lock was not confirmed") {
		t.Fatalf("lock unexpectedly absent: %v", err)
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

// Interrupt every command before or after it ran across all layouts,
// including the rollback after a definite refusal.
func TestInstallLostConnectionAtEveryStep(t *testing.T) {
	for _, reload := range []string{"true", "exit 3"} {
		for _, l := range layouts {
			total := commandCount(t, l, reload)
			for n := 0; n < total; n++ {
				for _, after := range []bool{false, true} {
					t.Run(fmt.Sprintf("reload=%s/%s/cmd%d/after=%t", reload, l.name, n, after), func(t *testing.T) {
						h := startShellHost(t)
						l.prepare(t, h)
						h.drop = func(i int) (bool, bool) { return i == n && !after, i == n && after }
						err := h.device(t, reload).Install(t.Context(), newPair)
						checkInterrupted(t, h, l, n, after, err)
						wantUnknown := n >= stepWriteKey && n <= stepReload || reload != "true" && n == stepReload+1
						if errors.Is(err, certpush.ErrOutcomeUnknown) != wantUnknown {
							t.Fatalf("wrong live-outcome classification, want unknown=%t: %v", wantUnknown, err)
						}
						wantCleanup := reload == "true" && n >= stepRemoveCopies
						if errors.Is(err, certpush.ErrInstallCleanupIncomplete) != wantCleanup {
							t.Fatalf("wrong cleanup disposition want=%t: %v", wantCleanup, err)
						}
					})
				}
			}
		}
	}
}

// The copy step's reply is lost after the copies were made: the targets
// were never touched, and the staged files and copies are preserved.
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
		h.read(t, "cert.pem"+oldSuffix) != "STALE CERT\n" || len(h.leftovers(t)) != 1 || len(h.srv.Execs()) != 3 {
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

func assertSSHErrorTreeSafe(t *testing.T, err error, private string) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), private) || strings.Contains(devmsg.Safe(err), private) {
		t.Fatal("remote content leaked in error tree")
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertSSHErrorTreeSafe(t, child, private)
		}
	case interface{ Unwrap() error }:
		assertSSHErrorTreeSafe(t, e.Unwrap(), private)
	}
}

func TestSSHCleanupIncompleteAfterAcknowledgedPublication(t *testing.T) {
	for _, n := range []int{stepRemoveCopies, stepRemoveCopies + 1} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			h := startShellHost(t)
			h.write(t, "cert.pem", "OLD CERT\n")
			h.write(t, "key.pem", "OLD KEY\n")
			h.drop = func(i int) (bool, bool) { return false, i == n }
			err := h.device(t, "true").Install(t.Context(), newPair)
			var refusal interface{ DeviceRefused() }
			if !errors.Is(err, certpush.ErrInstallCleanupIncomplete) || errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refusal) || len(h.srv.Execs()) != n+1 {
				t.Fatalf("wrong cleanup disposition or replay: %v", err)
			}
			if !strings.Contains(devmsg.Safe(err), lockedNote) {
				t.Fatal("safe cleanup diagnostic lost lock recovery guidance")
			}
			if h.read(t, "cert.pem") != "NEW CERT\n" || h.read(t, "key.pem") != "NEW KEY\n" {
				t.Fatal("acknowledged active pair changed during cleanup ambiguity")
			}
		})
	}
}

func TestSSHConfirmedRollbackIsDefiniteRefusal(t *testing.T) {
	h := startShellHost(t)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	err := h.device(t, "echo fixture-private-stderr >&2; exit 17").Install(t.Context(), newPair)
	var refusal interface{ DeviceRefused() }
	var status devmsg.ExitStatuser
	if !errors.As(err, &refusal) || !errors.As(err, &status) || status.ExitStatus() != 17 || errors.Is(err, certpush.ErrOutcomeUnknown) || errors.Is(err, certpush.ErrInstallCleanupIncomplete) {
		t.Fatalf("wrong restored refusal: %v", err)
	}
	assertSSHErrorTreeSafe(t, err, "fixture-private-stderr")
	if h.read(t, "cert.pem") != "OLD CERT\n" || h.read(t, "key.pem") != "OLD KEY\n" || len(h.leftovers(t)) != 0 {
		t.Fatal("old pair not confirmed restored")
	}
}

func TestSSHMissingRollbackCopyIsUnknownAndKeepsLock(t *testing.T) {
	h := startShellHost(t)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	base := h.srv.OnExec
	h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
		if strings.HasPrefix(cmd, "(r=0;") {
			_ = os.Remove(h.path("key.pem" + oldSuffix))
		}
		return base(cmd, stdin)
	}
	err := h.device(t, "exit 17").Install(t.Context(), newPair)
	var refusal interface{ DeviceRefused() }
	var status devmsg.ExitStatuser
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refusal) || !errors.As(err, &status) || status.ExitStatus() != 17 || len(h.srv.Execs()) != stepReload+2 {
		t.Fatalf("rollback mismatch reported definite or cleanup ran: %v", err)
	}
	if h.read(t, "cert.pem"+oldSuffix) != "OLD CERT\n" {
		t.Fatal("remaining backup retired")
	}
	if _, err := os.Stat(h.path("install-lock")); err != nil {
		t.Fatal("lock not retained")
	}
}

func TestRestoreCmdContradictoryAbsenceRetainsTarget(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "key")
	if err := os.WriteFile(p, []byte("NEW"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p+oldSuffix, []byte("OLD"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("sh", "-c", restoreCmd([]upload{{"key", p, nil, true}}, []bool{false})).Run(); err == nil {
		t.Fatal("contradictory absence was accepted")
	}
	if b, _ := os.ReadFile(p); string(b) != "NEW" {
		t.Fatal("active target deleted despite backup evidence")
	}
	if b, _ := os.ReadFile(p + oldSuffix); string(b) != "OLD" {
		t.Fatal("backup deleted")
	}
}

func TestSSHSessionOpenFailureIsPredispatch(t *testing.T) {
	h := startShellHost(t)
	d := h.device(t, "true")
	c, err := d.dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := run(c, "fixture-command", nil); !notSent(err) || len(h.srv.Execs()) != 0 {
		t.Fatalf("session failure not classified predispatch: %v", err)
	}
}
