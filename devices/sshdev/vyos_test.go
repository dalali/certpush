package sshdev

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

// runVyOSApply runs the vyos preset's reload command on this machine with
// VyOS's script-template replaced by fake configure/set/commit/save
// functions that log their arguments, and /config/auth by a temp folder.
// failOn makes the set whose path starts with it fail.
func runVyOSApply(t *testing.T, crt, key []byte, failOn string) (log string, err error) {
	t.Helper()
	log, _, err = runVyOSApplyEnv(t, crt, key, failOn)
	return log, err
}

// runVyOSApplyEnv also returns the script's output, and takes extra
// environment: SAVE_FAIL=1 makes save fail, CA_BOUND is what the fake
// cli-shell-api says the HTTPS service's ca-certificate is.
func runVyOSApplyEnv(t *testing.T, crt, key []byte, failOn string, env ...string) (log, output string, err error) {
	t.Helper()
	t.Helper()
	for _, tool := range []string{"bash", "openssl", "base64", "awk", "mktemp", "grep"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not found")
		}
	}
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth")
	if err := os.Mkdir(auth, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(auth, "certpush.crt"), crt, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(auth, "certpush.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(dir, "log")
	// The fake router's running and saved configurations; the running one
	// starts with a change of the router's own that was never saved.
	st := filepath.Join(dir, "state")
	vyosState = st
	if err := os.Mkdir(st, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st, "running"), []byte("set system host-name unsaved-live-change\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st, "saved"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	tmpl := filepath.Join(dir, "template")
	fake := `shopt -s expand_aliases
vyatta_exit() { [ -n "$1" ] && echo "Invalid command: [$1]"; return 0; }
alias exit=vyatta_exit
configure() { echo configure >> "$LOG"; cp "$ST/running" "$ST/working"; }
set() { echo "set $*" >> "$LOG"; case "$*" in "$FAIL"*) [ -n "$FAIL" ] && { echo "Set failed for $*"; return 1; };; esac; echo "set $*" >> "$ST/working"; }
delete() { echo "delete $*" >> "$LOG"; echo "delete $*" >> "$ST/working"; }
commit() { echo commit >> "$LOG"; cp "$ST/working" "$ST/running"; }
save() { if [ -n "$1" ]; then echo "save to file" >> "$LOG"; [ -e "$1" ] && { echo "would ask to overwrite $1"; return 1; }; cp "$ST/running" "$1"; else echo save >> "$LOG"; [ -n "$SAVE_FAIL" ] && return 1; [ -n "$SAVE_SILENT_FAIL" ] && return 0; cp "$ST/running" "$ST/saved"; fi; }
load() { echo "load" >> "$LOG"; cp "$1" "$ST/working"; }
cli-shell-api() { echo "$CA_BOUND"; }
`
	if err := os.WriteFile(tmpl, []byte(fake), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := strings.NewReplacer(
		"source /opt/vyatta/etc/functions/script-template", "source "+tmpl,
		"{cert}", shellQuote(filepath.Join(auth, "certpush.crt")),
		"{key}", shellQuote(filepath.Join(auth, "certpush.key")),
		"/bin/vbash", "bash",
		"/config/config.boot", shellQuote(filepath.Join(dir, "state", "saved")),
	).Replace(Presets["vyos"].ReloadCmd)
	c := exec.Command("bash", "-c", cmd)
	c.Env = append(append(os.Environ(), "LOG="+logFile, "ST="+st, "FAIL="+failOn), env...)
	out, err := c.CombinedOutput()
	b, _ := os.ReadFile(logFile)
	if err != nil {
		t.Logf("output: %s", out)
	}
	return string(b), string(out), err
}

// vyosState is the fake router's state folder of the last runVyOSApplyEnv.
var vyosState string

func setValue(t *testing.T, log, path string) string {
	t.Helper()
	for _, l := range strings.Split(log, "\n") {
		if v, ok := strings.CutPrefix(l, "set "+path+" "); ok {
			return v
		}
	}
	t.Fatalf("no %q in:\n%s", path, log)
	return ""
}

func der(t *testing.T, p []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(p)
	if b == nil {
		t.Fatal("no PEM block")
	}
	return b.Bytes
}

// The VyOS PKI and HTTPS docs: each certificate and the key go in as one
// base64 line, the key as PKCS #8 (the HTTPS service's nginx refused the old
// RSA form on real VyOS); the first intermediate becomes the CA the service
// appends; then commit and save.
func TestVyOSApplyLoadsPKIAndPointsHTTPSAtIt(t *testing.T) {
	leaf, key := testcert.SelfSigned("vyos.example.test")
	inter, _ := testcert.SelfSigned("VyOS fake intermediate")
	log, err := runVyOSApply(t, append(append([]byte{}, leaf...), inter...), key, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := setValue(t, log, "pki certificate certpush certificate"); got != base64.StdEncoding.EncodeToString(der(t, leaf)) {
		t.Fatalf("leaf %q", got)
	}
	k, err := base64.StdEncoding.DecodeString(setValue(t, log, "pki certificate certpush private key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKCS8PrivateKey(k); err != nil {
		t.Fatalf("key must be PKCS #8: %v", err)
	}
	if got := setValue(t, log, "pki ca certpush-ca certificate"); got != base64.StdEncoding.EncodeToString(der(t, inter)) {
		t.Fatalf("CA %q", got)
	}
	for _, want := range []string{"set service https certificates ca-certificate certpush-ca", "set service https certificates certificate certpush"} {
		if !strings.Contains(log, "\n"+want+"\n") {
			t.Fatalf("no %q in:\n%s", want, log)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(log), "commit\nsave") || !strings.HasPrefix(log, "configure\nsave to file\n") {
		t.Fatalf("want configure first and commit, save last:\n%s", log)
	}
}

func TestVyOSApplyWithoutChainSetsNoCA(t *testing.T) {
	leaf, key := testcert.SelfSigned("vyos.example.test")
	log, err := runVyOSApply(t, leaf, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log, "pki ca") || strings.Contains(log, "ca-certificate") {
		t.Fatalf("no chain, no CA:\n%s", log)
	}
}

func TestVyOSApplyStopsBeforeCommitWhenASetFails(t *testing.T) {
	leaf, key := testcert.SelfSigned("vyos.example.test")
	log, err := runVyOSApply(t, leaf, key, "pki certificate certpush private")
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(log, "commit") || strings.Contains(log, "\nsave\n") {
		t.Fatalf("a failed set must not be committed:\n%s", log)
	}
}

// VyOS's own output for the command carrying the key is never passed on.
func TestVyOSApplyKeyFailureHidesVyOSOutput(t *testing.T) {
	leaf, key := testcert.SelfSigned("vyos.example.test")
	log, out, err := runVyOSApplyEnv(t, leaf, key, "pki certificate certpush private")
	k := setValue(t, log, "pki certificate certpush private key")
	if err == nil || strings.Contains(out, k) || !strings.Contains(out, "VyOS refused the private key") {
		t.Fatalf("err %v, output %q", err, out)
	}
}

// A renewal without an intermediate after one with: the CA binding an
// earlier run made is removed, so nginx doesn't append the old one.
func TestVyOSApplyLeafOnlyDropsOldCABinding(t *testing.T) {
	leaf, key := testcert.SelfSigned("vyos.example.test")
	log, _, err := runVyOSApplyEnv(t, leaf, key, "", "CA_BOUND=certpush-ca")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log, "\ndelete service https certificates ca-certificate\n") {
		t.Fatalf("want the old CA binding removed:\n%s", log)
	}
	// Someone else's CA binding is left alone.
	log, _, err = runVyOSApplyEnv(t, leaf, key, "", "CA_BOUND=their-ca")
	if err != nil || strings.Contains(log, "delete") {
		t.Fatalf("err %v:\n%s", err, log)
	}
}

// More than one intermediate, or a file that isn't certificates, is refused
// before anything changes.
func TestVyOSApplyRefusesUnsupportedChains(t *testing.T) {
	leaf, key := testcert.SelfSigned("vyos.example.test")
	a, _ := testcert.SelfSigned("intermediate A")
	b, _ := testcert.SelfSigned("intermediate B")
	three := append(append(append([]byte{}, leaf...), a...), b...)
	for name, crt := range map[string][]byte{"two intermediates": three, "garbage": []byte("not a certificate\n")} {
		log, out, err := runVyOSApplyEnv(t, crt, key, "")
		if err == nil || strings.Contains(log, "configure") {
			t.Errorf("%s: err %v, output %q, log:\n%s", name, err, out, log)
		}
	}
}

// commit worked but save didn't: the saved configuration is loaded back and
// committed, and the run fails, so running and saved don't disagree.
func TestVyOSApplySaveFailureUndoesTheChange(t *testing.T) {
	leaf, key := testcert.SelfSigned("vyos.example.test")
	log, out, err := runVyOSApplyEnv(t, leaf, key, "", "SAVE_FAIL=1")
	if err == nil || !strings.Contains(out, "change was undone") {
		t.Fatalf("err %v, output %q", err, out)
	}
	if !strings.HasPrefix(log, "configure\nsave to file\n") || !strings.HasSuffix(strings.TrimSpace(log), "commit\nsave\nload\ncommit") {
		t.Fatalf("want a copy first, then commit, save, load, commit:\n%s", log)
	}
	// The router's own unsaved change survives; certpush's is gone.
	running, err := os.ReadFile(filepath.Join(vyosState, "running"))
	if err != nil {
		t.Fatal(err)
	}
	if string(running) != "set system host-name unsaved-live-change\n" {
		t.Fatalf("running configuration after the undo:\n%s", running)
	}
}

// VyOS's save exited 0 on real VyOS when it couldn't replace config.boot:
// a saved file without the new certificate counts as a failed save.
func TestVyOSApplySilentSaveFailureUndoesTheChange(t *testing.T) {
	leaf, key := testcert.SelfSigned("vyos.example.test")
	_, out, err := runVyOSApplyEnv(t, leaf, key, "", "SAVE_SILENT_FAIL=1")
	if err == nil || !strings.Contains(out, "change was undone") {
		t.Fatalf("err %v, output %q", err, out)
	}
	running, _ := os.ReadFile(filepath.Join(vyosState, "running"))
	if string(running) != "set system host-name unsaved-live-change\n" {
		t.Fatalf("running configuration after the undo:\n%s", running)
	}
}

// Without a copy of the running configuration nothing is changed.
func TestVyOSApplyStopsWithoutACopy(t *testing.T) {
	leaf, key := testcert.SelfSigned("vyos.example.test")
	log, out, err := runVyOSApplyEnv(t, leaf, key, "", "ST=/nonexistent")
	if err == nil || !strings.Contains(out, "nothing was changed") {
		t.Fatalf("err %v, output %q", err, out)
	}
	if strings.Contains(log, "set ") || strings.Contains(log, "commit") {
		t.Fatalf("changed something:\n%s", log)
	}
}

// The preset's script reads the files where they were written, also when
// the paths are overridden.
func TestVyOSPresetUsesOverriddenPaths(t *testing.T) {
	clearSSHEnv(t)
	t.Setenv(EnvHost, "vyos.example.test:22")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvCertPath, "/config/auth/other dir/my.crt")
	t.Setenv(EnvKeyPath, "/config/auth/other dir/my.key")
	c, err := PresetConfigFromEnv("vyos")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.ReloadCmd, "C='/config/auth/other dir/my.crt'") || !strings.Contains(c.ReloadCmd, "KF='/config/auth/other dir/my.key'") ||
		strings.Contains(c.ReloadCmd, "{cert}") {
		t.Fatalf("reload command doesn't use the paths:\n%s", c.ReloadCmd)
	}
	t.Setenv(EnvCertPath, "/config/auth/{domain}.crt")
	if _, err := PresetConfigFromEnv("vyos"); err == nil {
		t.Fatal("want {domain} refused for the vyos preset")
	}
}
