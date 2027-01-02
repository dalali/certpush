package sshdev

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type webminFixture struct {
	t                                 *testing.T
	dir, bin, conf, chain, restartLog string
	cmd                               string
}

func newWebminFixture(t *testing.T, original string) *webminFixture {
	t.Helper()
	dir := t.TempDir()
	f := &webminFixture{t: t, dir: dir, bin: filepath.Join(dir, "bin"), conf: filepath.Join(dir, "miniserv.conf"), chain: filepath.Join(dir, "chain.pem"), restartLog: filepath.Join(dir, "restarts")}
	if err := os.Mkdir(f.bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.conf, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.conf, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.chain, []byte("fixture chain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	f.cmd, err = fillPaths(Presets["webmin"].ReloadCmd, Config{CertPath: filepath.Join(dir, "cert.pem"), KeyPath: filepath.Join(dir, "key.pem"), ChainPath: f.chain})
	if err != nil {
		t.Fatal(err)
	}
	f.cmd = strings.ReplaceAll(f.cmd, "/etc/webmin/miniserv.conf", f.conf)
	return f
}

func (f *webminFixture) stub(name, body string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.bin, name), []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		f.t.Fatal(err)
	}
}

func (f *webminFixture) run(restart string) (string, int) {
	f.t.Helper()
	command := strings.ReplaceAll(f.cmd, "systemctl restart webmin", `{ printf '%s\n' restart >> "$WEBMIN_RESTARTS"; `+restart+`; }`)
	cmd := exec.Command("sh", "-c", command)
	cmd.Env = append(os.Environ(), "PATH="+f.bin+string(os.PathListSeparator)+os.Getenv("PATH"), "WEBMIN_RESTARTS="+f.restartLog, "WEBMIN_CONFIG="+f.conf)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		f.t.Fatal(err)
	}
	return string(out), exit.ExitCode()
}

func (f *webminFixture) read(path string) string {
	f.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

func (f *webminFixture) recoveryDirs() []string {
	f.t.Helper()
	dirs, err := filepath.Glob(f.conf + ".certpush.*")
	if err != nil {
		f.t.Fatal(err)
	}
	return dirs
}

func (f *webminFixture) metadata() string {
	f.t.Helper()
	cmd := exec.Command("ls", "-ldn", f.conf)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		f.t.Fatal(err)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 4 {
		f.t.Fatal("invalid fixture metadata")
	}
	return strings.Join([]string{fields[0], fields[2], fields[3]}, " ")
}

// A BSD-style sed that refuses in-place editing must never be reached; the
// result is portable text output, with each new setting on its own line.
func TestWebminPortableRewriteWithoutFinalNewline(t *testing.T) {
	const old = "keyfile=first\nport=10000\ncertfile=old\nssl=1\nkeyfile=duplicate\nextracas=old\n# no final newline"
	f := newWebminFixture(t, old)
	f.stub("sed", `printf '%s\n' 'sed unexpectedly invoked' >&2; exit 1`)
	meta := f.metadata()
	for i := 0; i < 2; i++ {
		out, status := f.run("true")
		if status != 0 {
			t.Fatalf("status=%d: %s", status, out)
		}
	}
	want := "port=10000\nssl=1\n# no final newline\nkeyfile=" + filepath.Join(f.dir, "key.pem") + "\ncertfile=" + filepath.Join(f.dir, "cert.pem") + "\nextracas=" + f.chain + "\n"
	if got := f.read(f.conf); got != want {
		t.Fatalf("wrong config: %q", got)
	}
	if f.metadata() != meta {
		t.Fatal("owner, group or mode changed")
	}
	if f.read(f.restartLog) != "restart\nrestart\n" || len(f.recoveryDirs()) != 0 {
		t.Fatal("wrong restart count or lingering snapshot")
	}
}

func TestWebminPortableRollbackExactBytes(t *testing.T) {
	const old = "keyfile=first\nport=10000\ncertfile=old\nssl=1\nkeyfile=duplicate\nextracas=old\n# no final newline"
	f := newWebminFixture(t, old)
	f.stub("sed", `exit 1`)
	meta := f.metadata()
	out, status := f.run("false")
	if status != 1 || !strings.Contains(out, "lines were set back") || strings.Contains(out, "not confirmed") {
		t.Fatalf("status=%d: %s", status, out)
	}
	if f.read(f.conf) != old || f.metadata() != meta {
		t.Fatal("original bytes or metadata not restored")
	}
	if f.read(f.restartLog) != "restart\n" || len(f.recoveryDirs()) != 0 {
		t.Fatal("wrong restart count or lingering snapshot")
	}
}

func TestWebminPreparationFailureDoesNotEditOrRestart(t *testing.T) {
	const old = "port=10000\nkeyfile=old\nssl=1"
	for _, kind := range []string{"mktemp", "copy", "edit", "mode", "acl-marker"} {
		t.Run(kind, func(t *testing.T) {
			f := newWebminFixture(t, old)
			meta := f.metadata()
			real := func(name string) string {
				t.Helper()
				path, err := exec.LookPath(name)
				if err != nil {
					t.Fatal(err)
				}
				return shellQuote(path)
			}
			switch kind {
			case "mktemp":
				f.stub("mktemp", `exit 1`)
			case "copy":
				f.stub("cp", `case "$3" in */original) exit 1;; esac; exec `+real("cp")+` "$@"`)
			case "edit":
				f.stub("awk", `case "$1" in '!/^keyfile='*) printf 'partial edit'; exit 1;; esac; exec `+real("awk")+` "$@"`)
			case "mode":
				f.stub("cp", real("cp")+` "$@" || exit 1; case "$3" in */miniserv.conf) chmod 0600 "$3";; esac`)
			case "acl-marker":
				f.stub("ls", `out=$(`+real("ls")+` "$@") || exit 1; first=${out%% *}; rest=${out#* }; printf '%s+ %s\n' "$first" "$rest"`)
			}
			out, status := f.run("true")
			if status != 1 || !strings.Contains(out, "so nothing was changed") {
				t.Fatalf("status=%d: %s", status, out)
			}
			if f.read(f.conf) != old || f.metadata() != meta {
				t.Fatal("config changed after preparation failure")
			}
			if _, err := os.Stat(f.restartLog); !os.IsNotExist(err) {
				t.Fatal("restart attempted after preparation failure")
			}
			if len(f.recoveryDirs()) != 0 {
				t.Fatal("unexpected recovery directory")
			}
		})
	}
}

func TestWebminRefusesUnsafeConfigLink(t *testing.T) {
	const old = "port=10000\nkeyfile=old"
	for _, kind := range []string{"symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			f := newWebminFixture(t, old)
			other := filepath.Join(f.dir, "other.conf")
			if err := os.Rename(f.conf, other); err != nil {
				t.Fatal(err)
			}
			var err error
			if kind == "symlink" {
				err = os.Symlink(other, f.conf)
			} else {
				err = os.Link(other, f.conf)
			}
			if err != nil {
				t.Skipf("cannot create fixture link: %v", err)
			}
			out, status := f.run("true")
			if status != 1 || !strings.Contains(out, "so nothing was changed") {
				t.Fatalf("status=%d: %s", status, out)
			}
			if f.read(other) != old || f.read(f.conf) != old {
				t.Fatal("linked config was changed")
			}
			linked, err := os.Lstat(f.conf)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "symlink" {
				if linked.Mode()&os.ModeSymlink == 0 {
					t.Fatal("symlink was replaced")
				}
			} else {
				original, err := os.Stat(other)
				if err != nil || !os.SameFile(linked, original) {
					t.Fatal("hardlink was replaced")
				}
			}
			if _, err := os.Stat(f.restartLog); !os.IsNotExist(err) {
				t.Fatal("unsafe config restarted")
			}
			if len(f.recoveryDirs()) != 0 {
				t.Fatal("unexpected recovery directory")
			}
		})
	}
}

func TestWebminRefusesConcurrentConfigChangeBeforePublication(t *testing.T) {
	f := newWebminFixture(t, "port=10000\nkeyfile=old")
	real, err := exec.LookPath("awk")
	if err != nil {
		t.Fatal(err)
	}
	f.stub("awk", `case "$1" in '!/^keyfile='*) `+shellQuote(real)+` "$@" || exit 1; printf '%s\n' changed > "$WEBMIN_CONFIG"; exit 0;; esac; exec `+shellQuote(real)+` "$@"`)
	out, status := f.run("true")
	if status != 1 || !strings.Contains(out, "so nothing was changed") {
		t.Fatalf("status=%d: %s", status, out)
	}
	if f.read(f.conf) != "changed\n" {
		t.Fatal("concurrent config edit overwritten")
	}
	if _, err := os.Stat(f.restartLog); !os.IsNotExist(err) {
		t.Fatal("restart attempted after changed config")
	}
	if len(f.recoveryDirs()) != 0 {
		t.Fatal("unexpected snapshot")
	}
}

func TestWebminDoesNotOverwriteUncertainConfig(t *testing.T) {
	const old = "port=10000\nkeyfile=old"
	for _, kind := range []string{"during-move", "during-restart", "during-successful-restart"} {
		t.Run(kind, func(t *testing.T) {
			f := newWebminFixture(t, old)
			// An unrelated recovery directory must not be removed.
			sibling := f.conf + ".certpush.sibling"
			if err := os.Mkdir(sibling, 0o700); err != nil {
				t.Fatal(err)
			}
			restart := `printf '%s\n' changed > "$WEBMIN_CONFIG"; false`
			if kind == "during-successful-restart" {
				restart = `printf '%s\n' changed > "$WEBMIN_CONFIG"; true`
			}
			if kind == "during-move" {
				real, err := exec.LookPath("mv")
				if err != nil {
					t.Fatal(err)
				}
				f.stub("mv", shellQuote(real)+` "$@" || exit 1; printf '%s\n' changed > "$WEBMIN_CONFIG"; exit 1`)
				restart = "true"
			}
			out, status := f.run(restart)
			if status != webminConfigUnconfirmed || !strings.Contains(out, "not confirmed") {
				t.Fatalf("status=%d: %s", status, out)
			}
			if f.read(f.conf) != "changed\n" {
				t.Fatal("unrelated setting was overwritten")
			}
			dirs := f.recoveryDirs()
			if len(dirs) != 2 {
				t.Fatalf("expected one retained snapshot and sibling: %v", dirs)
			}
			for _, dir := range dirs {
				if dir != sibling && f.read(filepath.Join(dir, "original")) != old {
					t.Fatal("original bytes lost")
				}
			}
			if kind == "during-move" {
				if _, err := os.Stat(f.restartLog); !os.IsNotExist(err) {
					t.Fatal("restart attempted after uncertain move")
				}
			} else if f.read(f.restartLog) != "restart\n" {
				t.Fatal("restart was repeated")
			}
		})
	}
}

func TestWebminCustomReloadStatusKeepsGenericSemantics(t *testing.T) {
	for _, cmd := range []string{"exit 76", "exit 77"} {
		t.Run(cmd, func(t *testing.T) {
			h := startShellHost(t)
			h.write(t, "key.pem", "OLD KEY\n")
			h.write(t, "cert.pem", "OLD CERT\n")
			leaf, key := testcert.SelfSigned("fixture.example.test")
			d, err := New(Config{Host: h.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true, Preset: "webmin", CertPath: h.path("cert.pem"), KeyPath: h.path("key.pem"), ReloadCmd: cmd})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			var refusal interface{ DeviceRefused() }
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || errors.Is(err, certpush.ErrInstallCleanupIncomplete) || !errors.As(err, &refusal) || !strings.Contains(err.Error(), "old files put back") {
				t.Fatalf("custom status interpreted as built-in marker: %v", err)
			}
			if h.read(t, "cert.pem") != "OLD CERT\n" || h.read(t, "key.pem") != "OLD KEY\n" {
				t.Fatal("generic rollback not performed")
			}
			if _, err := os.Stat(h.path("install-lock")); !os.IsNotExist(err) {
				t.Fatal("generic install lock retained")
			}
		})
	}
}

func TestWebminReplacementFailureRetainsRecoveryWithoutRestart(t *testing.T) {
	const old = "port=10000\nssl=1\n"
	for _, kind := range []string{"failed", "false-success", "directory-substitution"} {
		t.Run(kind, func(t *testing.T) {
			f := newWebminFixture(t, old)
			switch kind {
			case "failed":
				f.stub("mv", `exit 1`)
			case "false-success":
				f.stub("mv", `exit 0`)
			case "directory-substitution":
				real, err := exec.LookPath("mv")
				if err != nil {
					t.Fatal(err)
				}
				f.stub("mv", `rm -f "$WEBMIN_CONFIG"; mkdir "$WEBMIN_CONFIG"; exec `+shellQuote(real)+` "$@"`)
			}
			out, status := f.run("true")
			if status != webminConfigUnconfirmed || !strings.Contains(out, "replacement not confirmed") {
				t.Fatalf("status=%d: %s", status, out)
			}
			if kind == "directory-substitution" {
				if _, err := os.Stat(filepath.Join(f.conf, filepath.Base(f.conf))); !os.IsNotExist(err) {
					t.Fatal("staged file moved inside substituted directory")
				}
			} else if f.read(f.conf) != old {
				t.Fatal("failed replacement changed original")
			}
			if _, err := os.Stat(f.restartLog); !os.IsNotExist(err) {
				t.Fatal("restart followed unconfirmed replacement")
			}
			dirs := f.recoveryDirs()
			if len(dirs) != 1 || f.read(filepath.Join(dirs[0], "original")) != old {
				t.Fatal("original recovery lost")
			}
			if info, err := os.Stat(dirs[0]); err != nil || info.Mode().Perm() != 0o700 {
				t.Fatal("recovery directory not private")
			}
		})
	}
}

func TestWebminRollbackRequiresPostMoveVerification(t *testing.T) {
	const old = "port=10000\nssl=1\n"
	f := newWebminFixture(t, old)
	real, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	f.stub("mv", `if [ -f "$WEBMIN_CONFIG.moved" ]; then exit 0; fi; `+shellQuote(real)+` "$@" || exit 1; touch "$WEBMIN_CONFIG.moved"`)
	out, status := f.run("false")
	if status != webminConfigUnconfirmed || !strings.Contains(out, "lines back was not confirmed") || strings.Contains(out, "lines were set back") {
		t.Fatalf("status=%d: %s", status, out)
	}
	if f.read(f.conf) == old || f.read(f.restartLog) != "restart\n" {
		t.Fatal("fixture did not retain uncertain config")
	}
	dirs := f.recoveryDirs()
	if len(dirs) != 1 || f.read(filepath.Join(dirs[0], "original")) != old {
		t.Fatal("original recovery lost")
	}
}
