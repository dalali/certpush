package sshdev

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

// RabbitMQ's AMQPS listener takes separate operator-configured PEM paths:
// https://www.rabbitmq.com/docs/ssl
func TestRabbitMQPresetInstallsFullChainAndUsesExplicitRestart(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.OnExec = func(string, string) (string, uint32) { return "", 0 }
	clearSSHEnv(t)
	t.Setenv(EnvHost, srv.Addr)
	t.Setenv(EnvUser, "admin")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvInsecureHostKey, "true")
	t.Setenv(EnvCertPath, "/fixture/https-chain.pem")
	t.Setenv(EnvKeyPath, "/fixture/https-key.pem")
	if _, err := PresetConfigFromEnv("rabbitmq"); err == nil || !strings.Contains(err.Error(), EnvReloadCmd) {
		t.Fatal("expected an explicit reload command")
	}
	const restart = "fixture-restart"
	t.Setenv(EnvReloadCmd, restart)
	cfg, err := PresetConfigFromEnv("rabbitmq")
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil || d.Address() != "127.0.0.1:5671" {
		t.Fatal("expected the native RabbitMQ AMQPS port")
	}
	leaf, inter, key := testcert.Issued(false, "rabbitmq.example.test")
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
	if len(files) != 2 || files[cfg.CertPath] != string(pair.FullChain()) || files[cfg.KeyPath] != string(pair.KeyPEM) ||
		execs[len(execs)-1].Cmd != restart {
		t.Fatal("expected only the server chain and matching key deployed before explicit restart")
	}
}
