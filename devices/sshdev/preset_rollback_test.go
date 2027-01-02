package sshdev

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// presetOnHost is a preset's device with its files in the test host's
// folder and its reload command filled in for those paths; swap replaces
// the device's own paths and commands in the reload command.
func presetOnHost(t *testing.T, h *shellHost, name string, swap ...string) *Device {
	t.Helper()
	p := Presets[name]
	c := Config{Host: h.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true, Preset: name,
		CertPath: h.path("cert.pem"), KeyPath: h.path("key.pem"), EmptyChain: p.EmptyChain}
	if p.ChainPath != "" {
		c.ChainPath = h.path("chain.pem")
	}
	cmd, err := fillPaths(p.ReloadCmd, c)
	if err != nil {
		t.Fatal(err)
	}
	c.ReloadCmd = strings.NewReplacer(swap...).Replace(cmd)
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// webminOnHost keeps the device's reload command byte-identical to the
// built-in preset; only the fixture's remote shell rewrites its config
// pathname and service command. This exercises the private status contract
// without granting the same classification to custom reload commands.
func webminOnHost(t *testing.T, h *shellHost, restart string, swap ...string) *Device {
	t.Helper()
	c := Config{Host: h.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true, Preset: "webmin",
		CertPath: h.path("cert.pem"), KeyPath: h.path("key.pem"), ChainPath: h.path("chain.pem"), EmptyChain: true}
	var err error
	c.ReloadCmd, err = fillPaths(webminReload, c)
	if err != nil {
		t.Fatal(err)
	}
	base := h.srv.OnExec
	h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
		if cmd == c.ReloadCmd {
			cmd = strings.NewReplacer(append([]string{"/etc/webmin/miniserv.conf", h.path("miniserv.conf"), "systemctl restart webmin", restart}, swap...)...).Replace(cmd)
		}
		return base(cmd, stdin)
	}
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// fakeUCI is a small stand-in for OpenWrt's uci, written for these tests:
// options are kept as key=value lines, set and delete change the staged
// copy, and commit makes it the committed one. The section uhttpd.main
// reads as there unless FAKE_UCI_NO_SECTION is set. With FAKE_UCI_FAIL_COMMIT=n,
// the n-th commit and later ones fail.
const fakeUCI = `#!/bin/sh
s="$FAKE_UCI_DIR/staged"; c="$FAKE_UCI_DIR/committed"
[ "$1" = -q ] && shift
case "$1" in
get) if v=$(grep "^$2=" "$s"); then printf '%s\n' "${v#*=}"
  elif [ -z "$FAKE_UCI_NO_SECTION" ] && [ "$2" = uhttpd.main ]; then echo uhttpd
  else exit 1; fi ;;
set) k=${2%%=*}; grep -v "^$k=" "$s" > "$s.tmp"; printf '%s\n' "$2" >> "$s.tmp"; mv "$s.tmp" "$s" ;;
delete) grep -v "^$2=" "$s" > "$s.tmp"; mv "$s.tmp" "$s" ;;
commit) n=$(cat "$FAKE_UCI_DIR/commits" 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > "$FAKE_UCI_DIR/commits"
  if [ -n "$FAKE_UCI_FAIL_COMMIT" ] && [ "$n" -ge "$FAKE_UCI_FAIL_COMMIT" ]; then echo "fake: commit failed" >&2; exit 1; fi
  cp "$s" "$c" ;;
*) echo "fake: unknown uci command" >&2; exit 1 ;;
esac
`

func installFakeUCI(t *testing.T, h *shellHost, settings string) {
	t.Helper()
	bin := h.path("bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "uci"), []byte(fakeUCI), 0o700); err != nil {
		t.Fatal(err)
	}
	h.write(t, "staged", settings)
	h.write(t, "committed", settings)
	t.Setenv("FAKE_UCI_DIR", h.dir)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// sortedLines puts the lines of s in order, for settings whose order
// doesn't matter.
func sortedLines(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// When uhttpd doesn't restart, the openwrt reload command sets its cert and
// key settings back (removing one that wasn't set), and certpush puts the
// old files back, so uhttpd names its old files again.
func TestOpenWrtFailedRestartSetsSettingsBack(t *testing.T) {
	const before = "uhttpd.main.cert=/etc/acme/old.crt\nuhttpd.main.listen_https=0.0.0.0:443\n"
	h := startShellHost(t)
	installFakeUCI(t, h, before)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	d := presetOnHost(t, h, "openwrt", "/etc/init.d/uhttpd restart", "{ echo 'fake: restart failed' >&2; false; }")
	err := d.Install(context.Background(), newPair)
	if err == nil || !strings.Contains(err.Error(), "ssh: reload: old files put back") {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(h.printed(), "its cert and key settings were set back") {
		t.Fatalf("the command printed:\n%s", h.printed())
	}
	if got := h.read(t, "committed"); sortedLines(got) != sortedLines(before) {
		t.Fatalf("uci settings after a failed restart:\n%s", got)
	}
	if h.read(t, "cert.pem") != "OLD CERT\n" || h.read(t, "key.pem") != "OLD KEY\n" {
		t.Fatal("old files not put back")
	}

	// With a restart that works, uhttpd names the new files.
	h = startShellHost(t)
	installFakeUCI(t, h, before)
	d = presetOnHost(t, h, "openwrt", "/etc/init.d/uhttpd restart", "true")
	if err := d.Install(context.Background(), newPair); err != nil {
		t.Fatal(err)
	}
	got := h.read(t, "committed")
	for _, want := range []string{"uhttpd.main.cert=" + h.path("cert.pem"), "uhttpd.main.key=" + h.path("key.pem"), "uhttpd.main.listen_https=0.0.0.0:443"} {
		if !strings.Contains(got, want+"\n") {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}

// When miniserv doesn't restart, the webmin reload command writes its
// keyfile, certfile and extracas lines back as they were, and certpush puts
// the old files back.
func TestWebminFailedRestartSetsSettingsBack(t *testing.T) {
	const before = "keyfile=/etc/webmin/miniserv.pem\nport=10000\nextracas=old-chain\nkeyfile=other\nssl=1"
	leaf, key := testcert.SelfSigned("webmin.example.test")
	for _, restart := range []string{"{ echo 'fake: restart failed' >&2; false; }", "true"} {
		h := startShellHost(t)
		h.write(t, "miniserv.conf", before)
		h.write(t, "cert.pem", "OLD CERT\n")
		h.write(t, "key.pem", "OLD KEY\n")
		d := webminOnHost(t, h, restart)
		err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		conf := h.read(t, "miniserv.conf")
		if restart == "true" {
			if err != nil || !strings.Contains(conf, "certfile="+h.path("cert.pem")+"\n") {
				t.Fatalf("%v, miniserv.conf:\n%s", err, conf)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "ssh: reload: old files put back") {
			t.Fatalf("got %v", err)
		}
		if conf != before {
			t.Fatalf("miniserv.conf after a failed restart:\n%s", conf)
		}
		if h.read(t, "cert.pem") != "OLD CERT\n" || h.read(t, "key.pem") != "OLD KEY\n" || h.read(t, "chain.pem") != "(missing)" {
			t.Fatal("old files not put back")
		}
	}
}

// When setting uhttpd's settings back fails too, the command says so
// instead of saying they were set back.
func TestOpenWrtSettingsBackNotConfirmed(t *testing.T) {
	h := startShellHost(t)
	installFakeUCI(t, h, "uhttpd.main.cert=/etc/acme/old.crt\n")
	t.Setenv("FAKE_UCI_FAIL_COMMIT", "2") // the first commit sets the new paths
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	d := presetOnHost(t, h, "openwrt", "/etc/init.d/uhttpd restart", "{ echo 'fake: restart failed' >&2; false; }")
	err := d.Install(context.Background(), newPair)
	if err == nil {
		t.Fatal("no error after a failed restart")
	}
	if out := h.printed(); !strings.Contains(out, "setting its cert and key settings back was not confirmed") ||
		strings.Contains(out, "settings were set back") {
		t.Fatalf("the command printed:\n%s", out)
	}
}

// When writing miniserv.conf's lines back fails, the command says so
// instead of saying they were set back.
func TestWebminSettingsBackNotConfirmed(t *testing.T) {
	leaf, key := testcert.SelfSigned("webmin.example.test")
	h := startShellHost(t)
	h.write(t, "miniserv.conf", "port=10000\nkeyfile=/etc/webmin/miniserv.pem\n")
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	// The restart fails after putting a folder where the file was, so the
	// write-back can't change it.
	conf := h.path("miniserv.conf")
	restart := "{ rm -f " + conf + "; mkdir " + conf + "; echo 'fake: restart failed' >&2; false; }"
	d := webminOnHost(t, h, restart)
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "Webmin configuration replacement or rollback not confirmed") || !strings.Contains(err.Error(), "install lock retained") {
		t.Fatalf("expected uncertain config restoration, got %v", err)
	}
	if out := h.printed(); !strings.Contains(out, "lines back was not confirmed") || strings.Contains(out, "lines were set back") {
		t.Fatalf("the command printed:\n%s", out)
	}
	// The generic certificate transaction must not restore or delete its
	// recovery copies when the config write-back is uncertain.
	if h.read(t, "cert.pem") != string(leaf) || h.read(t, "key.pem") != string(key) || h.read(t, "cert.pem"+oldSuffix) != "OLD CERT\n" || h.read(t, "key.pem"+oldSuffix) != "OLD KEY\n" {
		t.Fatal("active or recovery certificate files changed after uncertainty")
	}
	if _, err := os.Stat(h.path("install-lock")); err != nil {
		t.Fatal("install lock was released")
	}
	dirs, err := filepath.Glob(h.path("miniserv.conf.certpush.*"))
	if err != nil || len(dirs) != 1 {
		t.Fatalf("expected one private recovery directory, got %v %v", dirs, err)
	}
	original, err := os.ReadFile(filepath.Join(dirs[0], "original"))
	if err != nil || string(original) != "port=10000\nkeyfile=/etc/webmin/miniserv.pem\n" {
		t.Fatal("original config bytes not retained")
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil || !strings.Contains(err.Error(), "another install is running or requires recovery") {
		t.Fatalf("second install was not blocked: %v", err)
	}
	count := 0
	for _, exec := range h.srv.Execs() {
		if exec.Cmd == d.cfg.ReloadCmd {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("reload replayed: %d", count)
	}
}

// When uhttpd's settings section can't be read, a missing option can't be
// told from a failed read: the command changes nothing and fails.
func TestOpenWrtUnreadableSectionChangesNothing(t *testing.T) {
	const before = "uhttpd.main.cert=/etc/acme/old.crt\n"
	h := startShellHost(t)
	installFakeUCI(t, h, before)
	t.Setenv("FAKE_UCI_NO_SECTION", "1")
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	d := presetOnHost(t, h, "openwrt", "/etc/init.d/uhttpd restart", "true")
	if err := d.Install(context.Background(), newPair); err == nil {
		t.Fatal("no error with an unreadable section")
	}
	if !strings.Contains(h.printed(), "could not read the uhttpd.main section, so nothing was changed") {
		t.Fatalf("the command printed:\n%s", h.printed())
	}
	if got := h.read(t, "staged"); got != before {
		t.Fatalf("uci settings changed:\n%s", got)
	}
}

// When miniserv.conf can't be read, its lines can't be kept for a write-back:
// the command changes nothing and fails.
func TestWebminUnreadableConfigChangesNothing(t *testing.T) {
	leaf, key := testcert.SelfSigned("webmin.example.test")
	h := startShellHost(t)
	conf := h.path("miniserv.conf")
	if err := os.Mkdir(conf, 0o700); err != nil { // grep can't read a folder
		t.Fatal(err)
	}
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	d := webminOnHost(t, h, "true")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil {
		t.Fatal("no error with an unreadable miniserv.conf")
	}
	if !strings.Contains(h.printed(), "so nothing was changed") {
		t.Fatalf("the command printed:\n%s", h.printed())
	}
	if h.read(t, "cert.pem") != "OLD CERT\n" {
		t.Fatal("old files not put back")
	}
}

func TestWebminManagedStatusRequiresExactBuiltIn(t *testing.T) {
	p := Presets["webmin"]
	c := Config{Host: "fixture.example.test", User: "root", Preset: "webmin", CertPath: p.CertPath, KeyPath: p.KeyPath, ChainPath: p.ChainPath}
	cmd, err := fillPaths(webminReload, c)
	if err != nil {
		t.Fatal(err)
	}
	c.ReloadCmd = cmd
	d, err := New(c)
	if err != nil || !d.managedWebminReload {
		t.Fatalf("exact built-in outcome contract not set: %v", err)
	}
	for _, custom := range []string{"exit 76", "exit 77", cmd + "\n# custom"} {
		c.ReloadCmd = custom
		d, err = New(c)
		if err != nil || d.managedWebminReload {
			t.Fatalf("custom command acquired built-in outcome contract: %v", err)
		}
	}
}

func TestWebminForeignConfigAfterRestartRetainsBothGenerations(t *testing.T) {
	for _, result := range []string{"false", "true"} {
		t.Run(result, func(t *testing.T) {
			h := startShellHost(t)
			const before = "port=10000\nssl=1\n"
			h.write(t, "miniserv.conf", before)
			h.write(t, "cert.pem", "OLD CERT\n")
			h.write(t, "key.pem", "OLD KEY\n")
			conf := h.path("miniserv.conf")
			restart := "{ printf 'port=10001\\nssl=1\\n' > " + shellQuote(conf) + "; " + result + "; }"
			d := webminOnHost(t, h, restart)
			err := d.Install(t.Context(), newPair)
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "Webmin configuration replacement or rollback not confirmed") {
				t.Fatalf("expected typed uncertain Webmin result: %v", err)
			}
			if h.read(t, "miniserv.conf") != "port=10001\nssl=1\n" || h.read(t, "cert.pem") == "OLD CERT\n" || h.read(t, "key.pem") == "OLD KEY\n" || h.read(t, "cert.pem"+oldSuffix) != "OLD CERT\n" || h.read(t, "key.pem"+oldSuffix) != "OLD KEY\n" {
				t.Fatal("intervening configuration or certificate recovery changed")
			}
			dirs, err := filepath.Glob(conf + ".certpush.*")
			if err != nil || len(dirs) != 1 {
				t.Fatal("private original configuration was discarded")
			}
			original, err := os.ReadFile(filepath.Join(dirs[0], "original"))
			if err != nil || string(original) != before {
				t.Fatal("original bytes lost")
			}
			if info, err := os.Stat(h.path("install-lock")); err != nil || !info.IsDir() {
				t.Fatal("install lock was released despite unknown Webmin result")
			}
			if err = d.Install(t.Context(), newPair); err == nil {
				t.Fatal("new install allowed despite retained recovery")
			}
		})
	}
}

func TestWebminConfirmedRestartWithCleanupFailureRetainsRecovery(t *testing.T) {
	h := startShellHost(t)
	const before = "port=10000\nssl=1\n"
	h.write(t, "miniserv.conf", before)
	h.write(t, "cert.pem", "OLD CERT\n")
	h.write(t, "key.pem", "OLD KEY\n")
	d := webminOnHost(t, h, "true", `rm -f "$tmp/original" "$tmp/expected" "$tmp/$base" 2>/dev/null && rmdir "$tmp" 2>/dev/null`, "false")
	err := d.Install(t.Context(), newPair)
	if !errors.Is(err, certpush.ErrInstallCleanupIncomplete) || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("confirmed restart did not preserve cleanup disposition: %v", err)
	}
	if !strings.Contains(h.read(t, "miniserv.conf"), "certfile="+h.path("cert.pem")+"\n") || h.read(t, "cert.pem") == "OLD CERT\n" || h.read(t, "key.pem") == "OLD KEY\n" || h.read(t, "cert.pem"+oldSuffix) != "OLD CERT\n" || h.read(t, "key.pem"+oldSuffix) != "OLD KEY\n" {
		t.Fatal("confirmed new configuration or recovery material changed")
	}
	if _, err := os.Stat(h.path("install-lock")); err != nil {
		t.Fatal("cleanup-incomplete result released lock")
	}
	dirs, err := filepath.Glob(h.path("miniserv.conf.certpush.*"))
	if err != nil || len(dirs) != 1 {
		t.Fatal("cleanup fixture did not retain private staging")
	}
	original, err := os.ReadFile(filepath.Join(dirs[0], "original"))
	if err != nil || string(original) != before {
		t.Fatal("private recovery lost")
	}
}
