package sshdev

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

// Presets with built-in defaults are run against the fake SSH server.
// Explicit-only Gitea and Forgejo presets have their own fixture tests.
func TestPresets(t *testing.T) {
	for _, name := range PresetNames() {
		if Presets[name].OperatorTLS {
			continue
		}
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
			if Presets[name].RSAOnly {
				c.CertPEM = append(rsaLeafPEM(t), []byte("-----BEGIN CERTIFICATE-----\nI\n-----END CERTIFICATE-----\n")...)
			}
			if strings.Contains(Presets[name].CertPath, "{domain}") {
				leaf, _ := testcert.SelfSigned("site.example.test")
				c.CertPEM = append(leaf, []byte("-----BEGIN CERTIFICATE-----\nI\n-----END CERTIFICATE-----\n")...)
			}
			if err := d.Install(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			p := Presets[name]
			p.CertPath = strings.ReplaceAll(p.CertPath, "{domain}", "site.example.test")
			p.KeyPath = strings.ReplaceAll(p.KeyPath, "{domain}", "site.example.test")
			execs := withoutCopyRemoval(srv.Execs())
			got := remoteFiles(t, execs)
			last := execs[len(execs)-1].Cmd
			if p.KeyPath != "" && got[p.KeyPath] != string(c.KeyPEM) {
				t.Errorf("key not written to %s: %v", p.KeyPath, got)
			}
			if p.CertPath != "" && got[p.CertPath] != string(c.CertPEM) {
				t.Errorf("cert not written to %s", p.CertPath)
			}
			if p.CombinedPath != "" {
				both := got[strings.ReplaceAll(p.CombinedPath, "{hostname}", "tower")]
				ki, ci := strings.Index(both, "PRIVATE KEY"), strings.Index(both, "CERTIFICATE")
				if ki < 0 || ci < 0 || (ci < ki) != p.CombinedCertFirst || strings.Count(both, "BEGIN CERTIFICATE") != 2 {
					t.Errorf("combined file wrong: %q", both)
				}
			}
			if p.ChainPath != "" && !strings.Contains(got[p.ChainPath], "\nI\n") {
				t.Errorf("chain not written")
			}
			if last != cfg.ReloadCmd || (cfg.ReloadCmd != p.ReloadCmd && !regexp.MustCompile(`\{(cert|key|combined|chain)\}`).MatchString(p.ReloadCmd)) {
				t.Errorf("last command %q, want %q", last, cfg.ReloadCmd)
			}
		})
	}
}

var (
	uploadRe = regexp.MustCompile(`^umask 077 && cat > '([^']*)'$`)
	copyRe   = regexp.MustCompile(`^\(?(?:umask 077 && )?cat '([^']*)' > '([^']*)'\)?$`)
	stagedRe = regexp.MustCompile(regexp.QuoteMeta(installLockDir) + `/[a-f0-9]{32}/[0-9]+`)
)

func isUpload(cmd string) bool { return uploadRe.MatchString(cmd) && stagedRe.MatchString(cmd) }
func isLockCommand(cmd string) bool {
	return strings.Contains(cmd, installLockDir) &&
		(strings.HasPrefix(cmd, "umask 077; if mkdir ") || (strings.HasPrefix(cmd, "[ -d ") && strings.Contains(cmd, " && rm -f ") && strings.Contains(cmd, " && rmdir ")))
}

// remoteFiles replays staging and the writes from staged data. Lock
// lifecycle and actual cleanup are validated in the shell-host tests.
func remoteFiles(t *testing.T, execs []sshxtest.Exec) map[string]string {
	t.Helper()
	staged := map[string]string{}
	files := map[string]string{}
	for _, e := range execs {
		if m := uploadRe.FindStringSubmatch(e.Cmd); m != nil && isUpload(e.Cmd) {
			staged[m[1]] = e.Stdin
		} else if m := copyRe.FindStringSubmatch(e.Cmd); m != nil && stagedRe.MatchString(m[1]) {
			if data, ok := staged[m[1]]; ok {
				files[m[2]] = data
			} else {
				t.Errorf("copy did not use a staged file: %q", e.Cmd)
			}
		}
	}
	return files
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

// The paths and commands below are the ones the vendor articles and the
// open-source tools name (see the comments in presets.go).
func TestPresetsMatchVendorDocs(t *testing.T) {
	esxi := Presets["esxi"]
	if esxi.CertPath != "/etc/vmware/ssl/rui.crt" || esxi.KeyPath != "/etc/vmware/ssl/rui.key" {
		t.Errorf("esxi paths %+v", esxi)
	}
	// rhttpproxy serves 443, and without auto-backup.sh a reboot brings
	// the old certificate back; the order is tested in esxi_reload_test.go.
	for _, want := range []string{"hostd", "vpxa", "rhttpproxy", "/sbin/auto-backup.sh"} {
		if !strings.Contains(esxi.ReloadCmd, want) {
			t.Errorf("esxi reload %q lacks %q", esxi.ReloadCmd, want)
		}
	}

	unifi := Presets["unifi"]
	if unifi.CertPath != "/data/unifi-core/config/unifi-core.crt" || unifi.KeyPath != "/data/unifi-core/config/unifi-core.key" ||
		unifi.ReloadCmd != "systemctl restart unifi-core" {
		t.Errorf("unifi %+v", unifi)
	}

	qnap := Presets["qnap"]
	if qnap.CombinedPath != "/etc/stunnel/stunnel.pem" || qnap.ChainPath != "/etc/stunnel/uca.pem" ||
		!regexp.MustCompile(`^/etc/init\.d/Qthttpd\.sh restart \|\| .*; /etc/init\.d/thttpd\.sh restart \|\| .*; /etc/init\.d/stunnel\.sh restart \|\| `).MatchString(qnap.ReloadCmd) {
		t.Errorf("qnap %+v", qnap)
	}

	unraid := Presets["unraid"]
	if unraid.CombinedPath != "/boot/config/ssl/certs/{hostname}_unraid_bundle.pem" || unraid.ReloadCmd != "/etc/rc.d/rc.nginx reload" {
		t.Errorf("unraid %+v", unraid)
	}
}

// The webmin reload command points miniserv.conf at certpush's files without
// touching other settings, and running it twice leaves one line of each.
func TestWebminReloadEditsConfigOnce(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "miniserv.conf")
	orig := "port=10000\nssl=1\nkeyfile=/etc/webmin/miniserv.pem\nextracas=\n"
	if err := os.WriteFile(conf, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	chain := filepath.Join(dir, "certpush-chain.pem")
	if err := os.WriteFile(chain, []byte("CHAIN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := Presets["webmin"]
	cmd, err := fillPaths(p.ReloadCmd, Config{CertPath: p.CertPath, KeyPath: p.KeyPath, ChainPath: chain})
	if err != nil {
		t.Fatal(err)
	}
	cmd = strings.ReplaceAll(cmd, "/etc/webmin/miniserv.conf", conf)
	cmd = strings.ReplaceAll(cmd, "systemctl restart webmin", "true")
	for i := 0; i < 2; i++ {
		if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	b, _ := os.ReadFile(conf)
	want := "port=10000\nssl=1\nkeyfile=/etc/webmin/certpush-key.pem\ncertfile=/etc/webmin/certpush-cert.pem\nextracas=" + chain + "\n"
	if string(b) != want {
		t.Fatalf("miniserv.conf:\n%s", b)
	}

	// A certificate without intermediates leaves the chain file empty, and
	// extracas then names no file, so the old chain isn't sent.
	if err := os.WriteFile(chain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b, _ = os.ReadFile(conf)
	if !strings.HasSuffix(string(b), "\nextracas=\n") {
		t.Fatalf("miniserv.conf:\n%s", b)
	}
}

// The webmin preset empties its chain file for a certificate without
// intermediates, instead of keeping the old one.
func TestWebminEmptiesOldChain(t *testing.T) {
	clearSSHEnv(t)
	srv := sshxtest.Start(t)
	t.Setenv(EnvHost, srv.Addr)
	t.Setenv(EnvUser, "admin")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvInsecureHostKey, "true")
	cfg, err := PresetConfigFromEnv("webmin")
	if err != nil {
		t.Fatal(err)
	}
	d, _ := New(cfg)
	leaf, key := testcert.SelfSigned("webmin.example.test")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if got, ok := remoteFiles(t, srv.Execs())["/etc/webmin/certpush-chain.pem"]; !ok || got != "" {
		t.Fatalf("chain file not emptied: %q %v", got, ok)
	}
}

// openwrt, pihole and webmin point their software at the paths certpush
// writes, also when they are overridden.
func TestPresetReloadUsesOverriddenPaths(t *testing.T) {
	for _, tc := range []struct {
		preset string
		env    map[string]string
		want   []string
	}{
		{"openwrt", map[string]string{EnvCertPath: "/etc/ssl/my router.crt", EnvKeyPath: "/etc/ssl/my router.key"},
			[]string{"uhttpd.main.cert='/etc/ssl/my router.crt'", "uhttpd.main.key='/etc/ssl/my router.key'"}},
		{"pihole", map[string]string{EnvCombinedPath: "/srv/pihole/tls.pem"},
			[]string{"chown pihole:pihole '/srv/pihole/tls.pem'"}},
		{"webmin", map[string]string{EnvCertPath: "/srv/w/c.pem", EnvKeyPath: "/srv/w/k.pem", EnvChainPath: "/srv/w/ch.pem"},
			[]string{"'/srv/w/k.pem' '/srv/w/c.pem'", "c='/srv/w/ch.pem'"}},
	} {
		t.Run(tc.preset, func(t *testing.T) {
			clearSSHEnv(t)
			t.Setenv(EnvHost, "host.example.test")
			t.Setenv(EnvPassword, "pw")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			c, err := PresetConfigFromEnv(tc.preset)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tc.want {
				if !strings.Contains(c.ReloadCmd, w) {
					t.Errorf("reload command lacks %q:\n%s", w, c.ReloadCmd)
				}
			}
			p := Presets[tc.preset]
			for _, def := range []string{p.CertPath, p.KeyPath, p.CombinedPath, p.ChainPath} {
				if def != "" && strings.Contains(c.ReloadCmd, def) {
					t.Errorf("reload command still names the default %s:\n%s", def, c.ReloadCmd)
				}
			}
		})
	}
	clearSSHEnv(t)
	t.Setenv(EnvHost, "host.example.test")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvCombinedPath, "/srv/{hostname}.pem")
	if _, err := PresetConfigFromEnv("pihole"); err == nil {
		t.Fatal("want {hostname} refused in a path the reload command names")
	}
}

func rsaLeafPEM(t *testing.T) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unifi.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// An RSA-only preset refuses an ECDSA certificate before connecting.
func TestRSAOnlyPresetRefusesECDSA(t *testing.T) {
	t.Setenv(EnvHost, "127.0.0.1:1")
	t.Setenv(EnvUser, "root")
	t.Setenv(EnvPassword, "pw")
	t.Setenv(EnvInsecureHostKey, "true")
	cfg, err := PresetConfigFromEnv("unifi")
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("unifi.example.com")
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "RSA keys only") {
		t.Fatalf("want an RSA-only error, got %v", err)
	}
}

// The haproxy preset checks the configuration before it reloads: a failed
// check stops the command before systemctl runs.
func TestHAProxyChecksConfigBeforeReload(t *testing.T) {
	for _, ok := range []bool{true, false} {
		bin := t.TempDir()
		trace := filepath.Join(bin, "trace")
		status := "0"
		if !ok {
			status = "1"
		}
		for name, body := range map[string]string{
			"haproxy":   "echo \"haproxy $*\" >> \"$TRACE\"; exit " + status,
			"systemctl": "echo \"systemctl $*\" >> \"$TRACE\"",
		} {
			if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		c := exec.Command("sh", "-c", Presets["haproxy"].ReloadCmd)
		c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "TRACE="+trace)
		err := c.Run()
		b, _ := os.ReadFile(trace)
		got := string(b)
		if ok && (err != nil || got != "haproxy -c -q -f /etc/haproxy/haproxy.cfg\nsystemctl reload haproxy\n") {
			t.Fatalf("good check: %v, ran:\n%s", err, got)
		}
		if !ok && (err == nil || strings.Contains(got, "systemctl")) {
			t.Fatalf("failed check: %v, ran:\n%s", err, got)
		}
	}
}
