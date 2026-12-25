package sshdev

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestForgePresetsRequireExplicitSettings(t *testing.T) {
	for _, name := range []string{"gitea", "forgejo"} {
		t.Run(name, func(t *testing.T) {
			clearSSHEnv(t)
			t.Setenv(EnvHost, "fixture.example.test")
			t.Setenv(EnvPassword, "pw")
			t.Setenv(EnvUser, " ")
			_, err := PresetConfigFromEnv(name)
			for _, v := range []string{EnvUser, EnvCertPath, EnvKeyPath, EnvReloadCmd} {
				if err == nil || !strings.Contains(err.Error(), v) {
					t.Fatalf("missing diagnostic for %s: %v", v, err)
				}
			}
			t.Setenv(EnvUser, "admin")
			t.Setenv(EnvCertPath, "/srv/fixture/fullchain.pem")
			t.Setenv(EnvKeyPath, "/srv/fixture/../fixture/fullchain.pem")
			t.Setenv(EnvReloadCmd, "fixture-service restart")
			if _, err := PresetConfigFromEnv(name); err == nil || !strings.Contains(err.Error(), "distinct absolute") {
				t.Fatalf("accepted overlapping paths: %v", err)
			}
			for _, invalid := range []string{"/srv/fixture/fullchain.pem" + tmpSuffix, "/srv/fixture/fullchain.pem" + oldSuffix, "/srv/fixture/../fixture/key.pem"} {
				t.Setenv(EnvKeyPath, invalid)
				if _, err := PresetConfigFromEnv(name); err == nil || !strings.Contains(err.Error(), "distinct absolute") {
					t.Fatalf("accepted collision or noncanonical path: %v", err)
				}
			}
			t.Setenv(EnvKeyPath, "/srv/fixture/key.pem")
			for _, env := range []string{EnvCombinedPath, EnvChainPath} {
				t.Setenv(env, "/srv/fixture/other.pem")
				if _, err := PresetConfigFromEnv(name); err == nil || !strings.Contains(err.Error(), "separate chain path") {
					t.Fatalf("accepted unsupported %s: %v", env, err)
				}
				t.Setenv(env, "")
			}
		})
	}
}

func TestForgePresetsUploadChainAndRestart(t *testing.T) {
	// Built-in HTTPS reads the configured leaf-first chain and matching key:
	// https://docs.gitea.com/administration/https-setup/
	// https://forgejo.org/docs/latest/admin/config-cheat-sheet/#server-server
	for _, name := range []string{"gitea", "forgejo"} {
		t.Run(name, func(t *testing.T) {
			clearSSHEnv(t)
			srv := sshxtest.Start(t)
			srv.OnExec = func(string, string) (string, uint32) { return "", 0 }
			const crt = "/srv/fixture/fullchain.pem"
			const keypath = "/srv/fixture/key.pem"
			const reload = "fixture-service restart"
			t.Setenv(EnvHost, srv.Addr)
			t.Setenv(EnvUser, "admin")
			t.Setenv(EnvPassword, "pw")
			t.Setenv(EnvInsecureHostKey, "true")
			t.Setenv(EnvCertPath, crt)
			t.Setenv(EnvKeyPath, keypath)
			t.Setenv(EnvReloadCmd, reload)
			cfg, err := PresetConfigFromEnv(name)
			if err != nil {
				t.Fatal(err)
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			host, _, _ := net.SplitHostPort(srv.Addr)
			if d.Name() != name || d.Address() != net.JoinHostPort(host, "3000") {
				t.Fatal("wrong preset or default HTTPS address")
			}
			t.Setenv(EnvHTTPSAddr, "forge.example.test:8443")
			custom, err := PresetConfigFromEnv(name)
			if err != nil {
				t.Fatal(err)
			}
			cd, err := New(custom)
			if err != nil || cd.Address() != "forge.example.test:8443" {
				t.Fatal("wrong configured HTTPS address")
			}
			leaf, inter, key := testcert.Issued(false, "forge.example.test")
			_, other := testcert.SelfSigned("fixture-other.example.test")
			if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: other}); err == nil || len(srv.Execs()) != 0 {
				t.Fatal("mismatched key must fail without SSH commands")
			}
			c := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
			if err := d.Install(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			calls := withoutCopyRemoval(srv.Execs())
			if len(calls) == 0 || calls[len(calls)-1].Cmd != reload {
				t.Fatal("restart was not last")
			}
			files := remoteFiles(t, calls)
			if len(files) != 2 || files[crt] != string(c.FullChain()) || files[keypath] != string(key) {
				t.Fatal("wrong upload paths or PEM data")
			}
			if _, err := tls.X509KeyPair([]byte(files[crt]), []byte(files[keypath])); err != nil {
				t.Fatal("uploaded files do not form a matching pair")
			}
		})
	}
}
