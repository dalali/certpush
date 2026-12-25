package sshdev

import (
	"bytes"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestMosquittoRequiresExplicitConfiguration(t *testing.T) {
	clearSSHEnv(t)
	t.Setenv(EnvHost, "broker.example.test")
	t.Setenv(EnvPassword, "synthetic")
	if _, err := PresetConfigFromEnv("mosquitto"); err == nil {
		t.Fatal("accepted implicit login and reload")
	}
	t.Setenv(EnvUser, "broker-admin")
	t.Setenv(EnvReloadCmd, "synthetic-targeted-hup")
	t.Setenv(EnvCertPath, "/broker/fullchain.pem")
	t.Setenv(EnvKeyPath, "/broker/key.pem")
	for _, tc := range []struct{ env, value string }{
		{EnvKeyPath, "/broker/fullchain.pem"},
		{EnvKeyPath, "/broker/fullchain.pem" + tmpSuffix},
		{EnvKeyPath, "/broker/../key.pem"},
		{EnvKeyPath, "/broker/{domain}/key.pem"},
		{EnvKeyPath, "key.pem"},
		{EnvCombinedPath, "/broker/both.pem"},
		{EnvChainPath, "/broker/chain.pem"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv(tc.env, tc.value)
			if _, err := PresetConfigFromEnv("mosquitto"); err == nil {
				t.Fatal("accepted incompatible path")
			}
		})
	}
	c, err := PresetConfigFromEnv("mosquitto")
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil || d.Address() != "broker.example.test:8883" {
		t.Fatalf("config=%+v err=%v", c, err)
	}
	c.HTTPSAddr = "listener.example.test:9883"
	d, err = New(c)
	if err != nil || d.Address() != c.HTTPSAddr {
		t.Fatalf("verification override not preserved: %v", err)
	}
}

// Synthetic SSH shell runner; the broker contract is the documented reload
// of the listener's certfile and keyfile after its SIGHUP:
// https://mosquitto.org/man/mosquitto-conf-5.html
// https://mosquitto.org/man/mosquitto-8.html
func TestMosquittoInstallsFullChainAndReloads(t *testing.T) {
	srv := sshxtest.Start(t)
	const reload = "synthetic-targeted-hup"
	d, err := New(Config{Preset: "mosquitto", Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/broker/fullchain.pem", KeyPath: "/broker/key.pem", ReloadCmd: reload})
	if err != nil {
		t.Fatal(err)
	}
	leaf, chain, key := testcert.Issued(false, "broker.example.test")
	c := certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
	wrong := c
	_, wrong.KeyPEM = testcert.SelfSigned("other.example.test")
	secretChain := c
	secretChain.ChainPEM = append(append([]byte{}, chain...), key...)
	for _, bad := range []certpush.Certificate{wrong, secretChain} {
		if err := d.Install(t.Context(), bad); err == nil {
			t.Fatal("accepted invalid certificate material")
		}
		if len(srv.Execs()) != 0 {
			t.Fatal("invalid certificate reached SSH")
		}
	}
	if err := d.Install(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	calls := withoutCopyRemoval(srv.Execs())
	if len(calls) < 2 || calls[len(calls)-1].Cmd != reload {
		t.Fatal("targeted reload was not last")
	}
	var certWrite, keyWrite bool
	for _, call := range calls {
		switch {
		case strings.Contains(call.Cmd, "cat > '/broker/fullchain.pem"+tmpSuffix+"'"):
			certWrite = bytes.Equal([]byte(call.Stdin), c.FullChain())
		case strings.Contains(call.Cmd, "umask 077 && cat > '/broker/key.pem"+tmpSuffix+"'"):
			keyWrite = bytes.Equal([]byte(call.Stdin), key)
		}
	}
	if !certWrite || !keyWrite {
		t.Fatalf("missing full chain or restricted key write: cert=%v key=%v", certWrite, keyWrite)
	}
}

func TestMosquittoRequiresExplicitReloadWhenOtherSettingsAreValid(t *testing.T) {
	_, err := New(Config{Preset: "mosquitto", Host: "broker.example.test", User: "operator", Password: "synthetic",
		CertPath: "/broker/fullchain.pem", KeyPath: "/broker/key.pem"})
	if err == nil || !strings.Contains(err.Error(), EnvReloadCmd) {
		t.Fatal("wanted a missing reload command error")
	}
}
