package sshdev

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// Every preset is run against the fake SSH server: the files it writes and
// the reload command must match the preset.
func TestPresets(t *testing.T) {
	for _, name := range PresetNames() {
		t.Run(name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			srv.OnExec = func(cmd, _ string) (string, uint32) {
				if strings.HasPrefix(cmd, "hostname") {
					return "tower\n", 0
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
			if d.Name() != name {
				t.Fatal(d.Name())
			}
			c := certpush.Certificate{CertPEM: []byte("-----BEGIN CERTIFICATE-----\nL\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nI\n-----END CERTIFICATE-----\n"), KeyPEM: []byte("-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----\n")}
			if err := d.Install(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			p := Presets[name]
			got := map[string]string{}
			var last string
			for _, e := range srv.Execs() {
				got[e.Cmd] = e.Stdin
				last = e.Cmd
			}
			if p.KeyPath != "" && got["umask 077 && cat > '"+p.KeyPath+"'"] != string(c.KeyPEM) {
				t.Errorf("key not written to %s: %v", p.KeyPath, got)
			}
			if p.CertPath != "" && got["cat > '"+p.CertPath+"'"] != string(c.CertPEM) {
				t.Errorf("cert not written to %s", p.CertPath)
			}
			if p.CombinedPath != "" {
				both := got["umask 077 && cat > '"+strings.ReplaceAll(p.CombinedPath, "{hostname}", "tower")+"'"]
				ki, ci := strings.Index(both, "PRIVATE KEY"), strings.Index(both, "CERTIFICATE")
				if ki < 0 || ci < 0 || (ci < ki) != p.CombinedCertFirst || strings.Count(both, "BEGIN CERTIFICATE") != 2 {
					t.Errorf("combined file wrong: %q", both)
				}
			}
			if p.ChainPath != "" && !strings.Contains(got["cat > '"+p.ChainPath+"'"], "\nI\n") {
				t.Errorf("chain not written")
			}
			if last != p.ReloadCmd {
				t.Errorf("last command %q, want %q", last, p.ReloadCmd)
			}
		})
	}
}

func TestPresetOverrideAndMissing(t *testing.T) {
	t.Setenv(EnvHost, "")
	if _, err := PresetConfigFromEnv("openwrt"); err == nil || !strings.Contains(err.Error(), EnvHost) {
		t.Fatalf("got %v", err)
	}
	t.Setenv(EnvHost, "router")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvReloadCmd, "service uhttpd reload")
	c, err := PresetConfigFromEnv("openwrt")
	if err != nil || c.ReloadCmd != "service uhttpd reload" || c.User != "root" {
		t.Fatalf("%+v %v", c, err)
	}
	d, _ := New(c)
	if d.Address() != "router:443" {
		t.Fatal(d.Address())
	}
	c2, _ := PresetConfigFromEnv("cockpit")
	d2, _ := New(c2)
	if d2.Address() != "router:9090" {
		t.Fatal(d2.Address())
	}
}
