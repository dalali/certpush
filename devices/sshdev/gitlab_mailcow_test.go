package sshdev

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

// presetDevice starts a fake SSH server and builds the named preset
// against it. reload is the exit status of the preset's reload command.
func presetDevice(t *testing.T, name string, reload uint32) (*sshxtest.Server, *Device) {
	t.Helper()
	clearSSHEnv(t)
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if cmd == Presets[name].ReloadCmd {
			return "", reload
		}
		return "", 0
	}
	t.Setenv(EnvHost, srv.Addr)
	t.Setenv(EnvUser, "admin")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvInsecureHostKey, "true")
	cfg, err := PresetConfigFromEnv(name)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return srv, d
}

// GitLab's "Configure SSL for a Linux package installation": the full chain
// in /etc/gitlab/ssl/<external_url host>.crt, the key in <host>.key (created
// private), then "gitlab-ctl hup nginx" for a renewed certificate.
func TestGitLabPresetNamesFilesAfterTheSite(t *testing.T) {
	leaf, key := testcert.SelfSigned("GitLab.Example.test", "registry.example.test")
	inter, _ := testcert.SelfSigned("GitLab fake intermediate")
	srv, d := presetDevice(t, "gitlab", 0)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	calls := srv.Execs()
	if last := calls[len(calls)-1].Cmd; last != "gitlab-ctl hup nginx" {
		t.Fatalf("last command %q", last)
	}
	files := remoteFiles(t, calls[:len(calls)-1])
	crt, k := files["/etc/gitlab/ssl/gitlab.example.test.crt"], files["/etc/gitlab/ssl/gitlab.example.test.key"]
	if crt != string(leaf)+string(inter) {
		t.Fatalf("crt must hold the leaf then the chain, got %q", crt)
	}
	if k != string(key) {
		t.Fatal("key not written")
	}
	var keyUpload bool
	for _, c := range calls {
		if c.Cmd == "umask 077 && cat > '/etc/gitlab/ssl/gitlab.example.test.key.certpush-new'" {
			keyUpload = true
		}
	}
	if !keyUpload {
		t.Fatalf("the key must be uploaded private: %v", calls)
	}
}

// A name that can't be a file name stops before anything on the host
// changes, with a hint on how to set the paths instead.
func TestDomainPathRefusesBadNames(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"*.example.test", "wildcard"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf, key := testcert.SelfSigned(tc.name)
			srv, d := presetDevice(t, "gitlab", 0)
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), EnvCertPath) {
				t.Fatalf("got %v", err)
			}
			if n := len(srv.Execs()); n != 0 {
				t.Fatalf("%d commands ran", n)
			}
		})
	}
	for _, bad := range []string{"a/b", "a..b", ".hidden", "a b", "x'y"} {
		_, err := pathDomain(certpush.Certificate{CertPEM: leafWithName(t, bad)})
		if err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := pathDomain(certpush.Certificate{CertPEM: []byte("not pem")}); err == nil {
		t.Error("bad PEM accepted")
	}
}

// leafWithName makes a certificate whose only DNS name is name, which
// testcert would accept as is.
func leafWithName(t *testing.T, name string) []byte {
	t.Helper()
	leaf, _ := testcert.SelfSigned(name)
	return leaf
}

// An explicit path override wins, so a wildcard certificate can still go to
// GitLab under the name gitlab.rb points at.
func TestGitLabPathOverride(t *testing.T) {
	leaf, key := testcert.SelfSigned("*.example.test")
	clearSSHEnv(t)
	t.Setenv(EnvCertPath, "/etc/gitlab/ssl/wild.crt")
	t.Setenv(EnvKeyPath, "/etc/gitlab/ssl/wild.key")
	srv := sshxtest.Start(t)
	t.Setenv(EnvHost, srv.Addr)
	t.Setenv(EnvUser, "admin")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvInsecureHostKey, "true")
	cfg, err := PresetConfigFromEnv("gitlab")
	if err != nil {
		t.Fatal(err)
	}
	d, _ := New(cfg)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	calls := srv.Execs()
	if remoteFiles(t, calls[:len(calls)-1])["/etc/gitlab/ssl/wild.crt"] != string(leaf) {
		t.Fatal("override path not used")
	}
}

// mailcow's "Use own certificates": cert.pem with the chain and key.pem in
// data/assets/ssl, then postfix, dovecot and nginx restarted. A failed
// restart (for example no mailcow containers) is reported.
func TestMailcowPreset(t *testing.T) {
	leaf, key := testcert.SelfSigned("mail.example.test")
	inter, _ := testcert.SelfSigned("mailcow fake intermediate")
	for _, exit := range []uint32{0, 1} {
		srv, d := presetDevice(t, "mailcow", exit)
		err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key})
		if exit == 0 && err != nil {
			t.Fatal(err)
		}
		if exit != 0 && (err == nil || !strings.Contains(err.Error(), "ssh: reload:")) {
			t.Fatalf("failed restart not reported: %v", err)
		}
		calls := srv.Execs()
		last := calls[len(calls)-1].Cmd
		for _, c := range []string{"postfix-mailcow", "dovecot-mailcow", "nginx-mailcow", "docker restart"} {
			if !strings.Contains(last, c) {
				t.Fatalf("reload %q lacks %s", last, c)
			}
		}
		files := remoteFiles(t, calls[:len(calls)-1])
		if files["/opt/mailcow-dockerized/data/assets/ssl/cert.pem"] != string(leaf)+string(inter) ||
			files["/opt/mailcow-dockerized/data/assets/ssl/key.pem"] != string(key) {
			t.Fatalf("files %v", files)
		}
	}
}
