package sshdev

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestESXiPresetWritesCertificateBeforeRestartAndBackup(t *testing.T) {
	// Broadcom KB 317244: rui.crt and rui.key live in /etc/vmware/ssl.
	// The reload itself is tested in esxi_reload_test.go.
	clearSSHEnv(t)
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) { return "", 0 }
	t.Setenv(EnvHost, srv.Addr)
	t.Setenv(EnvUser, "admin")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvInsecureHostKey, "true")
	cfg, err := PresetConfigFromEnv("esxi")
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("esxi.example.test")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	calls := withoutCopyRemoval(srv.Execs())
	if len(calls) == 0 {
		t.Fatal("no SSH commands")
	}
	files := remoteFiles(t, calls[:len(calls)-1])
	if len(files) != 2 || files["/etc/vmware/ssl/rui.crt"] != string(leaf) ||
		files["/etc/vmware/ssl/rui.key"] != string(key) {
		t.Fatal("ESXi paths and contents must be correct before reloading")
	}
	if got := calls[len(calls)-1].Cmd; !strings.Contains(got, esxiReload) {
		t.Fatalf("last command = %q, want the esxi reload", got)
	}
}

func TestESXiOtherPathsNeedTheirOwnReload(t *testing.T) {
	clearSSHEnv(t)
	t.Setenv(EnvHost, "esxi.example.test:22")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvCertPath, "/tmp/rui.crt")
	if _, err := PresetConfigFromEnv("esxi"); err == nil || !strings.Contains(err.Error(), EnvReloadCmd) {
		t.Fatalf("another certificate path with the built-in reload: want an error naming %s, got %v", EnvReloadCmd, err)
	}
	t.Setenv(EnvCertPath, "")
	t.Setenv(EnvKeyPath, "/tmp/rui.key")
	if _, err := PresetConfigFromEnv("esxi"); err == nil {
		t.Fatal("another key path with the built-in reload: want an error")
	}
	t.Setenv(EnvReloadCmd, "true")
	if _, err := PresetConfigFromEnv("esxi"); err != nil {
		t.Fatalf("other paths with their own reload: %v", err)
	}
}
