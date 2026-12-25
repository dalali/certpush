package sshdev

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

// HomeAssistant's native HTTPS takes separate operator-configured PEM paths:
// https://www.home-assistant.io/integrations/http/
func TestHomeAssistantPresetInstallsFullChainAndUsesExplicitRestart(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.OnExec = func(string, string) (string, uint32) { return "", 0 }
	clearSSHEnv(t)
	t.Setenv(EnvHost, srv.Addr)
	t.Setenv(EnvUser, "admin")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvInsecureHostKey, "true")
	t.Setenv(EnvCertPath, "/fixture/https-chain.pem")
	t.Setenv(EnvKeyPath, "/fixture/https-key.pem")
	if _, err := PresetConfigFromEnv("homeassistant"); err == nil || !strings.Contains(err.Error(), EnvReloadCmd) {
		t.Fatal("expected an explicit reload command")
	}
	const restart = "fixture-restart"
	t.Setenv(EnvReloadCmd, restart)
	cfg, err := PresetConfigFromEnv("homeassistant")
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil || d.Address() != "127.0.0.1:8123" {
		t.Fatal("expected the native HomeAssistant HTTPS port")
	}
	leaf, inter, key := testcert.Issued(false, "homeassistant.example.test")
	pair := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
	bad := pair
	bad.ChainPEM = key
	if err := d.Install(context.Background(), bad); err == nil || len(srv.Execs()) != 0 {
		t.Fatal("non-certificate PEM must be rejected before SSH")
	}
	if err := d.Install(context.Background(), pair); err != nil {
		t.Fatal(err)
	}
	execs := withoutCopyRemoval(srv.Execs())
	files := remoteFiles(t, execs)
	if files[cfg.CertPath] != string(pair.FullChain()) || files[cfg.KeyPath] != string(pair.KeyPEM) ||
		execs[len(execs)-1].Cmd != restart {
		t.Fatal("expected full chain and matching key deployed before explicit restart")
	}
}
