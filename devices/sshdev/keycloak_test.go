package sshdev

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

// Keycloak's native HTTPS takes separate operator-configured PEM paths:
// https://www.keycloak.org/server/enabletls
func TestKeycloakPresetInstallsFullChainAndUsesExplicitRestart(t *testing.T) {
	srv := sshxtest.Start(t)
	const refusedRestart = "fixture-refused-restart"
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if cmd == refusedRestart {
			return "", 1
		}
		return "", 0
	}
	clearSSHEnv(t)
	t.Setenv(EnvHost, srv.Addr)
	t.Setenv(EnvUser, "admin")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvInsecureHostKey, "true")
	t.Setenv(EnvCertPath, "/fixture/https-chain.pem")
	t.Setenv(EnvKeyPath, "/fixture/https-key.pem")
	if _, err := PresetConfigFromEnv("keycloak"); err == nil || !strings.Contains(err.Error(), EnvReloadCmd) {
		t.Fatal("expected an explicit reload command")
	}
	const restart = "fixture-restart"
	t.Setenv(EnvReloadCmd, restart)
	cfg, err := PresetConfigFromEnv("keycloak")
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil || d.Address() != "127.0.0.1:8443" {
		t.Fatal("expected the native Keycloak HTTPS port")
	}
	leaf, inter, key := testcert.Issued(false, "keycloak.example.test")
	pair := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
	bad := pair
	bad.ChainPEM = key
	if err := d.Install(context.Background(), bad); err == nil || len(srv.Execs()) != 0 {
		t.Fatal("non-certificate PEM must be rejected before SSH")
	}
	if err := d.Install(context.Background(), pair); err != nil {
		t.Fatal(err)
	}
	execs := srv.Execs()
	files := remoteFiles(t, execs)
	if files[cfg.CertPath] != string(pair.FullChain()) || files[cfg.KeyPath] != string(pair.KeyPEM) ||
		lastCmd(execs) != restart {
		t.Fatal("expected full chain and matching key deployed before explicit restart")
	}

	// Keycloak may still serve the previous certificate if restart failed.
	// A successful upload alone must not be reported as a successful install.
	cfg.ReloadCmd = refusedRestart
	d, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), pair); err == nil || !strings.Contains(err.Error(), "reload") {
		t.Fatal("expected the requested restart failure to reach the caller")
	}
	calls := withoutCopyRemoval(srv.Execs()[len(execs):])
	if len(calls) == 0 || calls[len(calls)-1].Cmd != refusedRestart {
		t.Fatal("expected the explicit restart attempt after deployment")
	}
}
