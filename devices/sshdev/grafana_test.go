package sshdev

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestGrafanaPresetUsesExistingHTTPSSettings(t *testing.T) {
	clearSSHEnv(t)
	srv := sshxtest.Start(t)
	t.Setenv(EnvHost, srv.Addr)
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvInsecureHostKey, "true")
	if _, err := PresetConfigFromEnv("grafana"); err == nil {
		t.Fatal("expected explicit operator configuration")
	}
	t.Setenv(EnvUser, "admin")
	t.Setenv(EnvCertPath, "/etc/grafana/web.crt")
	t.Setenv(EnvKeyPath, "/etc/grafana/web.key")
	t.Setenv(EnvReloadCmd, "systemctl restart grafana-server")
	cfg, err := PresetConfigFromEnv("grafana")
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	host, _, _ := net.SplitHostPort(srv.Addr)
	if d.Address() != net.JoinHostPort(host, "3000") {
		t.Fatalf("unexpected verification address %q", d.Address())
	}
	cfg.HTTPSAddr = "grafana.example.test:9443"
	if override, err := New(cfg); err != nil || override.Address() != cfg.HTTPSAddr {
		t.Fatal("verification override ignored")
	}
	leaf, key := testcert.SelfSigned("grafana.example.test")
	chain, _ := testcert.SelfSigned("issuer.example.test")
	_, wrong := testcert.SelfSigned("wrong.example.test")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: wrong}); err == nil || !strings.Contains(err.Error(), "matching PEM") || len(srv.Execs()) != 0 {
		t.Fatal("mismatched pair reached SSH")
	}
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
	if err := d.Install(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	calls := withoutCopyRemoval(srv.Execs())
	if len(calls) == 0 || calls[len(calls)-1].Cmd != cfg.ReloadCmd {
		t.Fatal("missing operator restart after certificate install")
	}
	files := remoteFiles(t, calls[:len(calls)-1])
	if files[cfg.CertPath] != string(cert.FullChain()) || files[cfg.KeyPath] != string(key) {
		t.Fatal("expected full chain and key at configured paths")
	}
	for _, call := range calls {
		if call.Cmd == "umask 077 && cat > '/etc/grafana/web.key.certpush-new'" {
			return
		}
	}
	t.Fatal("key was not staged privately")
}

func TestGrafanaPresetRejectsAmbiguousPathsAndMissingRestart(t *testing.T) {
	base := Config{Host: "grafana.example.test", User: "operator", Preset: "grafana", CertPath: "/ssl/grafana.crt", KeyPath: "/ssl/grafana.key", ReloadCmd: "systemctl restart grafana-server"}
	for name, change := range map[string]func(*Config){
		"relative":        func(c *Config) { c.KeyPath = "grafana.key" },
		"same":            func(c *Config) { c.KeyPath = c.CertPath },
		"collision":       func(c *Config) { c.KeyPath = c.CertPath + oldSuffix },
		"combined":        func(c *Config) { c.CombinedPath = "/ssl/combined.pem" },
		"missing restart": func(c *Config) { c.ReloadCmd = " " },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			change(&c)
			if _, err := New(c); err == nil {
				t.Fatal("invalid settings accepted")
			}
		})
	}
}
