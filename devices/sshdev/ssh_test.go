package sshdev

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

func TestInstallWritesFilesAndReloads(t *testing.T) {
	srv := sshxtest.Start(t)
	d, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/etc/ssl/my cert.pem", KeyPath: "/etc/ssl/key.pem", ReloadCmd: "systemctl reload nginx"})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n"), ChainPEM: []byte("CHAIN\n"), KeyPEM: []byte("KEY\n")})
	if err != nil {
		t.Fatal(err)
	}
	want := []sshxtest.Exec{
		{Cmd: "umask 077 && cat > '/etc/ssl/key.pem.certpush-new'", Stdin: "KEY\n"},
		{Cmd: "cat > '/etc/ssl/my cert.pem.certpush-new'", Stdin: "CERT\nCHAIN\n"},
		{Cmd: `for f in '/etc/ssl/key.pem' '/etc/ssl/my cert.pem'; do [ ! -e "$f" ] || [ -w "$f" ] || { echo "can't write $f" >&2; exit 1; }; done && ` +
			`if [ -e '/etc/ssl/key.pem' ]; then (umask 077 && cat '/etc/ssl/key.pem' > '/etc/ssl/key.pem.certpush-old') || exit 1; ` +
			`else rm -f '/etc/ssl/key.pem.certpush-old' && echo certpush-absent:0; fi && ` +
			`if [ -e '/etc/ssl/my cert.pem' ]; then (umask 077 && cat '/etc/ssl/my cert.pem' > '/etc/ssl/my cert.pem.certpush-old') || exit 1; ` +
			`else rm -f '/etc/ssl/my cert.pem.certpush-old' && echo certpush-absent:1; fi`},
		{Cmd: "(umask 077 && cat '/etc/ssl/key.pem.certpush-new' > '/etc/ssl/key.pem') && rm -f '/etc/ssl/key.pem.certpush-new'"},
		{Cmd: "cat '/etc/ssl/my cert.pem.certpush-new' > '/etc/ssl/my cert.pem' && rm -f '/etc/ssl/my cert.pem.certpush-new'"},
		{Cmd: "systemctl reload nginx"},
		{Cmd: "rm -f '/etc/ssl/key.pem.certpush-old' '/etc/ssl/my cert.pem.certpush-old'"},
	}
	checkExecs(t, srv.Execs(), want)
}

// A failed upload must leave the old key and certificate alone: nothing is
// copied over a target, the temporary files are removed and nothing reloads.
func TestInstallUploadFailureLeavesOldFiles(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if cmd == "cat > '/etc/ssl/cert.pem.certpush-new'" {
			return "No space left on device", 1
		}
		return "", 0
	}
	d, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/etc/ssl/cert.pem", KeyPath: "/etc/ssl/key.pem", ReloadCmd: "systemctl reload nginx"})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n"), KeyPEM: []byte("KEY\n")})
	if err == nil || !strings.Contains(err.Error(), "upload certificate") || !strings.Contains(err.Error(), "old files left in place") {
		t.Fatalf("got %v", err)
	}
	want := []sshxtest.Exec{
		{Cmd: "umask 077 && cat > '/etc/ssl/key.pem.certpush-new'", Stdin: "KEY\n"},
		{Cmd: "cat > '/etc/ssl/cert.pem.certpush-new'", Stdin: "CERT\n"},
		{Cmd: "rm -f '/etc/ssl/key.pem.certpush-new' '/etc/ssl/cert.pem.certpush-new'"},
	}
	checkExecs(t, srv.Execs(), want)
}

// A failed copy over a target stops there and removes the temporary files
// not yet copied; no reload runs.
func TestInstallCopyFailureStops(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if strings.HasPrefix(cmd, "cat '/etc/ssl/cert.pem.certpush-new' >") {
			return "read-only file system", 1
		}
		return "", 0
	}
	d, _ := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/etc/ssl/cert.pem", KeyPath: "/etc/ssl/key.pem", ReloadCmd: "reload"})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n"), KeyPEM: []byte("KEY\n")})
	if err == nil || !strings.Contains(err.Error(), "write certificate") {
		t.Fatalf("got %v", err)
	}
	execs := srv.Execs()
	var cmds []string
	for _, e := range execs {
		cmds = append(cmds, e.Cmd)
	}
	all := strings.Join(cmds, "\n")
	// The key was already replaced, so it must be put back from its copy.
	for _, want := range []string{
		"rm -f '/etc/ssl/cert.pem.certpush-new'",
		"{ if [ -e '/etc/ssl/key.pem.certpush-old' ]; then (umask 077 && cat '/etc/ssl/key.pem.certpush-old' > '/etc/ssl/key.pem') || r=1; else r=1; fi; }",
		"{ if [ -e '/etc/ssl/cert.pem.certpush-old' ]; then cat '/etc/ssl/cert.pem.certpush-old' > '/etc/ssl/cert.pem' || r=1; else r=1; fi; }",
		"rm -f '/etc/ssl/key.pem.certpush-old' '/etc/ssl/cert.pem.certpush-old'",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in:\n%s", want, all)
		}
	}
	for _, e := range execs {
		if e.Cmd == "reload" {
			t.Fatal("reload ran after a failed write")
		}
	}
}

// withoutCopyRemoval drops the last commands while they only deal with the
// copies of the old files (removed after a good reload; put back, then
// removed, after a failed one), so the reload command is last again.
func withoutCopyRemoval(execs []sshxtest.Exec) []sshxtest.Exec {
	for n := len(execs); n > 0 && strings.Contains(execs[n-1].Cmd, oldSuffix); n = len(execs) {
		execs = execs[:n-1]
	}
	return execs
}

// lastCmd is the last command of withoutCopyRemoval(execs).
func lastCmd(execs []sshxtest.Exec) string {
	execs = withoutCopyRemoval(execs)
	if len(execs) == 0 {
		return ""
	}
	return execs[len(execs)-1].Cmd
}

func checkExecs(t *testing.T, got, want []sshxtest.Exec) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d calls: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d: got %+v want %+v", i, got[i], want[i])
		}
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote("a'b"); got != `'a'"'"'b'` {
		t.Fatal(got)
	}
}

func TestAddress(t *testing.T) {
	d, _ := New(Config{Host: "nas.example.com", User: "u", CertPath: "c", KeyPath: "k"})
	if d.Address() != "nas.example.com:443" {
		t.Fatal(d.Address())
	}
}

func clearSSHEnv(t *testing.T) {
	for _, k := range []string{EnvHost, EnvUser, EnvKeyFile, EnvPassword, EnvKnownHosts, EnvInsecureHostKey,
		EnvCertPath, EnvKeyPath, EnvReloadCmd, EnvHTTPSAddr, EnvCombinedPath, EnvChainPath} {
		t.Setenv(k, "")
	}
}

func TestConfigFromEnv(t *testing.T) {
	clearSSHEnv(t)
	_, err := ConfigFromEnv()
	for _, want := range []string{EnvHost, EnvUser, EnvCertPath, EnvKeyPath, EnvKeyFile + " or " + EnvPassword} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v lacks %s", err, want)
		}
	}

	t.Setenv(EnvHost, "web01")
	t.Setenv(EnvUser, "root")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvCertPath, "/etc/ssl/c.pem")
	t.Setenv(EnvKeyPath, "/etc/ssl/k.pem")
	t.Setenv(EnvReloadCmd, "nginx -s reload")
	t.Setenv(EnvHTTPSAddr, "web01:8443")
	t.Setenv(EnvInsecureHostKey, "true")
	c, err := ConfigFromEnv()
	if err != nil || c.Host != "web01" || c.CertPath != "/etc/ssl/c.pem" || c.KeyPath != "/etc/ssl/k.pem" ||
		c.ReloadCmd != "nginx -s reload" || c.HTTPSAddr != "web01:8443" || !c.InsecureHostKey {
		t.Fatalf("%+v %v", c, err)
	}

	t.Setenv(EnvInsecureHostKey, "perhaps")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), EnvInsecureHostKey) {
		t.Fatalf("got %v", err)
	}
	t.Setenv(EnvInsecureHostKey, "")

	// A combined path stands in for the cert and key paths.
	t.Setenv(EnvCertPath, "")
	t.Setenv(EnvKeyPath, "")
	t.Setenv(EnvCombinedPath, "/etc/haproxy/site.pem")
	t.Setenv(EnvChainPath, "/etc/haproxy/chain.pem")
	c, err = ConfigFromEnv()
	if err != nil || c.CombinedPath != "/etc/haproxy/site.pem" || c.ChainPath != "/etc/haproxy/chain.pem" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := New(c); err != nil {
		t.Fatal(err)
	}
}

func TestPresetCombinedAndChainOverride(t *testing.T) {
	clearSSHEnv(t)
	t.Setenv(EnvHost, "nas")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvCombinedPath, "/share/stunnel.pem")
	t.Setenv(EnvChainPath, "/share/uca.pem")
	c, err := PresetConfigFromEnv("qnap")
	if err != nil || c.CombinedPath != "/share/stunnel.pem" || c.ChainPath != "/share/uca.pem" || !c.CombinedCertFirst {
		t.Fatalf("%+v %v", c, err)
	}
}

// writeKnownHosts starts a fake server and writes a known_hosts file with
// key for its address.
func writeKnownHosts(t *testing.T, addr string, key ssh.PublicKey) string {
	host, port, _ := strings.Cut(addr, ":")
	p := filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize("[" + host + "]:" + port)}, key)
	if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKnownHostsChecked(t *testing.T) {
	srv := sshxtest.Start(t)
	cert := certpush.Certificate{CertPEM: []byte("CERT\n"), KeyPEM: []byte("KEY\n")}

	// The right key, learned from the server itself, is accepted.
	var serverKey ssh.PublicKey
	probe := &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.Password("pw")},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { serverKey = k; return nil }}
	if c, err := ssh.Dial("tcp", srv.Addr, probe); err != nil {
		t.Fatal(err)
	} else {
		c.Close()
	}
	d, _ := New(Config{Host: srv.Addr, User: "admin", Password: "pw", KnownHosts: writeKnownHosts(t, srv.Addr, serverKey),
		CertPath: "/c", KeyPath: "/k"})
	if err := d.Install(context.Background(), cert); err != nil {
		t.Fatalf("known key refused: %v", err)
	}

	// Another key for the same address is refused before anything is sent.
	n := len(srv.Execs())
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	otherKey, _ := ssh.NewPublicKey(other)
	d, _ = New(Config{Host: srv.Addr, User: "admin", Password: "pw", KnownHosts: writeKnownHosts(t, srv.Addr, otherKey),
		CertPath: "/c", KeyPath: "/k"})
	if err := d.Install(context.Background(), cert); err == nil || !strings.Contains(err.Error(), "key mismatch") {
		t.Fatalf("want key mismatch, got %v", err)
	}
	if len(srv.Execs()) != n {
		t.Fatal("commands ran on a host with the wrong key")
	}

	// A missing known_hosts file is an error, not a silent skip.
	d, _ = New(Config{Host: srv.Addr, User: "admin", Password: "pw", KnownHosts: filepath.Join(t.TempDir(), "none"),
		CertPath: "/c", KeyPath: "/k"})
	if err := d.Install(context.Background(), cert); err == nil || !strings.Contains(err.Error(), "known_hosts") {
		t.Fatalf("got %v", err)
	}
}

func TestInstallUnwritableTargetChangesNothing(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if strings.HasPrefix(cmd, "for f in") {
			return "can't write /etc/ssl/cert.pem", 1
		}
		return "", 0
	}
	d, _ := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/etc/ssl/cert.pem", KeyPath: "/etc/ssl/key.pem", ReloadCmd: "reload"})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n"), KeyPEM: []byte("KEY\n")})
	if err == nil || !strings.Contains(err.Error(), "old files left in place") {
		t.Fatalf("got %v", err)
	}
	for _, e := range srv.Execs() {
		if strings.Contains(e.Cmd, "> '/etc/ssl/key.pem'") || strings.Contains(e.Cmd, "> '/etc/ssl/cert.pem'") || e.Cmd == "reload" {
			t.Fatalf("a target was written or the service reloaded: %q", e.Cmd)
		}
	}
}
