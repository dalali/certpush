package traefik

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dalali/certpush"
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
	if len(e) != 6 || e[1].Cmd == e[4].Cmd {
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
