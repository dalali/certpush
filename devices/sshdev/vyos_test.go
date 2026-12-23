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
	for _, tool := range []string{"bash", "openssl", "base64", "awk", "mktemp"} {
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
	tmpl := filepath.Join(dir, "template")
	fake := `configure() { echo configure >> "$LOG"; }
set() { echo "set $*" >> "$LOG"; case "$*" in "$FAIL"*) [ -n "$FAIL" ] && return 1;; esac; return 0; }
commit() { echo commit >> "$LOG"; }
save() { echo save >> "$LOG"; }
`
	if err := os.WriteFile(tmpl, []byte(fake), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := strings.NewReplacer(
		"source /opt/vyatta/etc/functions/script-template", "source "+tmpl,
		"/config/auth/", auth+"/",
		"/bin/vbash", "bash",
	).Replace(Presets["vyos"].ReloadCmd)
	c := exec.Command("bash", "-c", cmd)
	c.Env = append(os.Environ(), "LOG="+logFile, "FAIL="+failOn)
	out, err := c.CombinedOutput()
	b, _ := os.ReadFile(logFile)
	if err != nil {
		t.Logf("output: %s", out)
	}
	return string(b), err
}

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
	if !strings.HasSuffix(strings.TrimSpace(log), "commit\nsave") || !strings.HasPrefix(log, "configure\n") {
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
	if strings.Contains(log, "commit") || strings.Contains(log, "save") {
		t.Fatalf("a failed set must not be committed:\n%s", log)
	}
}
