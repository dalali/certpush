package traefik

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func testConfig(t *testing.T, s *sshxtest.Server) Config {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "known_hosts")
	conn, err := net.Dial("tcp", s.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var line string
	_, _, _, _ = ssh.NewClientConn(conn, s.Addr, &ssh.ClientConfig{User: "admin", HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		line = knownhosts.Line([]string{knownhosts.Normalize(s.Addr)}, k)
		return errors.New("fixture only collects the host key")
	}})
	if line == "" {
		t.Fatal("missing fixture host key")
	}
	if err := os.WriteFile(dst, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return Config{Host: s.Addr, User: "admin", Password: "pw", KnownHostsFile: dst, ConfigFile: "/watched/managed.yaml", CertDir: "/data/certs", ServiceCertDir: "/certs", VerifyAddr: "proxy.example.test:443"}
}

func TestInstallPublishesOnlyAfterMatchingPair(t *testing.T) {
	s := sshxtest.Start(t)
	d, err := New(testConfig(t, s))
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "traefik" || d.Address() != "proxy.example.test:443" {
		t.Fatal("wrong device identity")
	}
	// Fake Linux SSH commands and Traefik's documented dynamic file scheme.
	// https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-certificates/
	// https://doc.traefik.io/traefik/reference/install-configuration/providers/others/file/
	s.OnExec = func(cmd, _ string) (string, uint32) {
		if strings.HasPrefix(cmd, "umask 077; mkdir '") || strings.HasPrefix(cmd, "test ! -L ") && !strings.Contains(cmd, " && mv -f ") {
			return "", 0
		}
		if !strings.Contains(cmd, "grep -Fxq") || !strings.HasSuffix(cmd, " '/watched/managed.yaml'") {
			t.Error("publish did not protect the dedicated destination")
			return "", 1
		}
		fields := strings.Split(cmd, "'")
		stage := fields[len(fields)-4]
		yaml, ok := s.File(stage)
		if !ok {
			t.Error("configuration missing at publish")
			return "", 1
		}
		generation := strings.TrimSuffix(strings.TrimPrefix(stage, "/watched/."), ".tmp")
		if !strings.Contains(string(yaml), "/certs/"+generation+"/chain.pem") || !strings.Contains(string(yaml), "/certs/"+generation+"/key.pem") {
			t.Error("wrong Traefik-visible file paths")
		}
		if _, ok := s.File("/data/certs/" + generation + "/key.pem"); !ok {
			t.Error("key not staged before publish")
		}
		if _, ok := s.File("/data/certs/" + generation + "/chain.pem"); !ok {
			t.Error("chain not staged before publish")
		}
		return "", 0
	}
	for i := 0; i < 2; i++ {
		leaf, key := testcert.SelfSigned("proxy.example.test")
		if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
			t.Fatal(err)
		}
	}
	e := s.Execs()
	if len(e) != 8 || e[1].Cmd == e[5].Cmd {
		t.Fatal("renewal must use fresh paths and no restart")
	}
}

func TestInvalidInputAndRemoteRefusal(t *testing.T) {
	s := sshxtest.Start(t)
	cfg := testConfig(t, s)
	bad := cfg
	bad.ConfigFile = "/watched/../unrelated.yaml"
	if _, err := New(bad); err == nil {
		t.Fatal("accepted noncanonical path")
	}
	s.OnExec = func(cmd, _ string) (string, uint32) {
		if strings.HasPrefix(cmd, "umask 077; mkdir '") || strings.HasPrefix(cmd, "test ! -L ") && !strings.Contains(cmd, " && mv -f ") {
			return "", 0
		}
		return "synthetic-private-content", 1
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Install(context.Background(), certpush.Certificate{}); err == nil || len(s.Execs()) != 0 {
		t.Fatal("invalid PEM reached SSH")
	}
	leaf, key := testcert.SelfSigned("proxy.example.test")
	if err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil || !strings.Contains(err.Error(), "could not publish") || strings.Contains(err.Error(), "synthetic-private-content") {
		t.Fatal("wanted clean publish refusal")
	}
	// The staging command has its own guarded marker-failure cleanup,
	// but no command may remove staged files after the rename attempt.
	if calls := s.Execs(); len(calls) != 3 || !strings.Contains(calls[2].Cmd, " && mv -f ") {
		t.Fatal("an uncertain publish must not trigger a cleanup command")
	}
}

func TestUnmanagedConfigurationIsRefusedBeforeStaging(t *testing.T) {
	s := sshxtest.Start(t)
	d, err := New(testConfig(t, s))
	if err != nil {
		t.Fatal(err)
	}
	s.OnExec = func(cmd, _ string) (string, uint32) {
		if !strings.HasPrefix(cmd, "test ! -L ") || strings.Contains(cmd, "mv -f") {
			t.Error("unexpected operation after rejecting existing configuration")
		}
		return "synthetic ownership refusal", 1
	}
	leaf, key := testcert.SelfSigned("proxy.example.test")
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "not absent or certpush-managed") ||
		strings.Contains(err.Error(), "synthetic ownership refusal") || len(s.Execs()) != 1 {
		t.Fatalf("expected a clean ownership error before staging: %v", err)
	}
}

func TestStageFailureAfterKeyUsesPrivateModeAndRemovesFiles(t *testing.T) {
	s := sshxtest.Start(t)
	d, err := New(testConfig(t, s))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	keyStaged := false
	d.upload = func(client *ssh.Client, file string, data []byte, mode os.FileMode) error {
		if strings.HasSuffix(file, "/key.pem") {
			if mode.Perm() != 0600 {
				t.Fatalf("key mode is %04o", mode.Perm())
			}
			keyStaged = true
		}
		if strings.HasSuffix(file, ".tmp") {
			cancel()
			return ctx.Err()
		}
		return sshx.SCPUpload(client, file, data, mode)
	}
	leaf, key := testcert.SelfSigned("proxy.example.test")
	err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !keyStaged || !strings.Contains(err.Error(), "stage dynamic configuration") {
		t.Fatal("expected a failure after the private key upload")
	}
	e := s.Execs()
	if len(e) != 3 || !strings.HasPrefix(e[2].Cmd, "rm -f ") || !strings.Contains(e[2].Cmd, "/key.pem") ||
		!strings.Contains(e[2].Cmd, "/chain.pem") || !strings.Contains(e[2].Cmd, ownerMarker) {
		t.Fatal("expected cleanup of only the aborted generation and manifest")
	}
}

func TestPruneOnlyOwnedUnreferencedGenerations(t *testing.T) {
	root := filepath.Clean(t.TempDir())
	target := filepath.Join(root, "managed.yaml")
	gen := func(c string) string { return "certpush-" + strings.Repeat(c, 32) }
	current, previous, old, foreign, alias := gen("1"), gen("2"), gen("3"), gen("4"), gen("5")
	writeDir := func(n, owner string) {
		t.Helper()
		dir := filepath.Join(root, n)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"key.pem": "synthetic key", "chain.pem": "synthetic chain", ownerMarker: owner + "\n"} {
			if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeDir(current, target)
	writeDir(previous, target)
	writeDir(old, target)
	writeDir(foreign, target+"-other")
	writeDir(old+"-extra", target)
	if err := os.Symlink(filepath.Join(root, foreign), filepath.Join(root, alias)); err != nil {
		t.Fatal(err)
	}
	visible := filepath.Join(root, current)
	if err := os.WriteFile(target, []byte(dynamicConfig(visible)), 0600); err != nil {
		t.Fatal(err)
	}
	prev, ok := previousGeneration(dynamicConfig(filepath.Join(root, previous)), root)
	if !ok || prev != previous {
		t.Fatal("failed to identify previous managed generation")
	}
	if _, ok := previousGeneration(dynamicConfig(filepath.Join(root, "../unrelated", previous)), root); ok {
		t.Fatal("accepted a previous generation outside the configured root")
	}
	if out, err := exec.Command("sh", "-c", pruneCommand(root, target, visible, current, previous)).CombinedOutput(); err != nil {
		t.Fatalf("prune command failed: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, old)); !os.IsNotExist(err) {
		t.Fatal("the older owned generation was not pruned")
	}
	for _, name := range []string{current, previous, foreign, alias, old + "-extra"} {
		if _, err := os.Stat(filepath.Join(root, name, "key.pem")); err != nil {
			t.Fatalf("removed the wrong private key: %s", name)
		}
	}
}

func TestBracketedIPv6SSHHost(t *testing.T) {
	for _, tc := range []struct{ host, port, want, failure string }{
		{"[2001:db8::1]", "", "[2001:db8::1]:22", ""},
		{"[fe80::1%test0]", "2222", "[fe80::1%test0]:2222", ""},
		{"[2001:db8::1]:2222", "", "[2001:db8::1]:2222", ""},
		{"[2001:db8::1]:2222", "2223", "", "conflicting SSH ports"},
		{"[2001:db8::1]", "65536", "", "invalid SSH address"},
	} {
		c := Config{Host: tc.host, Port: tc.port, User: "fixture", Password: "fixture", ConfigFile: "/watched/tls.yaml", CertDir: "/data/certs", VerifyAddr: "[2001:db8::2]:443"}
		d, err := New(c)
		if tc.failure != "" {
			if err == nil || !strings.Contains(err.Error(), tc.failure) {
				t.Fatalf("%q: expected %q, got %v", tc.host, tc.failure, err)
			}
			continue
		}
		if err != nil || d.ssh.Addr() != tc.want || d.Address() != c.VerifyAddr {
			t.Fatalf("%q: address changed or construction failed: %v", tc.host, err)
		}
	}
}
