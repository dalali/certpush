package sshdev

import (
	"context"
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
	const before = "port=10000\nssl=1\nkeyfile=/etc/webmin/miniserv.pem\n"
	leaf, key := testcert.SelfSigned("webmin.example.test")
	for _, restart := range []string{"{ echo 'fake: restart failed' >&2; false; }", "true"} {
		h := startShellHost(t)
		h.write(t, "miniserv.conf", before)
		h.write(t, "cert.pem", "OLD CERT\n")
		h.write(t, "key.pem", "OLD KEY\n")
		d := presetOnHost(t, h, "webmin", "/etc/webmin/miniserv.conf", h.path("miniserv.conf"), "systemctl restart webmin", restart)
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
	d := presetOnHost(t, h, "webmin", "/etc/webmin/miniserv.conf", h.path("miniserv.conf"), "systemctl restart webmin", restart)
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil {
		t.Fatal("no error after a failed restart")
	}
	if out := h.printed(); !strings.Contains(out, "lines back was not confirmed") {
		t.Fatalf("the command printed:\n%s", out)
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
	d := presetOnHost(t, h, "webmin", "/etc/webmin/miniserv.conf", conf, "systemctl restart webmin", "true")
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
