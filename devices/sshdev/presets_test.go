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
			p := Presets[name]
			if name == "grafana" {
				p.CertPath, p.KeyPath, p.ReloadCmd = "/etc/grafana/web.crt", "/etc/grafana/web.key", "systemctl restart grafana-server"
				t.Setenv(EnvCertPath, p.CertPath)
				t.Setenv(EnvKeyPath, p.KeyPath)
				t.Setenv(EnvReloadCmd, p.ReloadCmd)
			}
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
			if name == "grafana" {
				c.CertPEM, c.KeyPEM = testcert.SelfSigned("grafana.example.test")
			}
			if err := d.Install(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			p.CertPath = strings.ReplaceAll(p.CertPath, "{domain}", "site.example.test")
			p.KeyPath = strings.ReplaceAll(p.KeyPath, "{domain}", "site.example.test")
			execs := srv.Execs()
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
			if last != cfg.ReloadCmd || (cfg.ReloadCmd != p.ReloadCmd && !strings.Contains(p.ReloadCmd, "{cert}")) {
				t.Errorf("last command %q, want %q", last, cfg.ReloadCmd)
			}
		})
	}
}

var (
	uploadRe = regexp.MustCompile(`^(?:umask 077 && )?cat > '([^']*)'$`)
	copyRe   = regexp.MustCompile(`^\(?(?:umask 077 && )?cat '([^']*)' > '([^']*)'\)? && rm -f '([^']*)'$`)
)

// remoteFiles replays the upload and copy commands Install sends and returns
// the files they leave on the host. No temporary file may be left behind.
func remoteFiles(t *testing.T, execs []sshxtest.Exec) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, e := range execs {
		if m := uploadRe.FindStringSubmatch(e.Cmd); m != nil {
			files[m[1]] = e.Stdin
		} else if m := copyRe.FindStringSubmatch(e.Cmd); m != nil {
			if m[1] != m[3] || m[1] != m[2]+tmpSuffix {
				t.Errorf("odd copy command %q", e.Cmd)
			}
			files[m[2]] = files[m[1]]
			delete(files, m[1])
		}
	}
	for f := range files {
		if strings.HasSuffix(f, tmpSuffix) {
			t.Errorf("temporary file %s left behind", f)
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
	// Restarting hostd and vpxa alone leaves rhttpproxy, which serves 443,
	// on the old certificate; and without auto-backup.sh a reboot before the
	// hourly backup brings the old certificate back.
	for _, want := range []string{"ssl_reset", "/sbin/auto-backup.sh"} {
		if !strings.Contains(esxi.ReloadCmd, want) {
			t.Errorf("esxi reload %q lacks %q", esxi.ReloadCmd, want)
		}
	}
	if !strings.HasSuffix(esxi.ReloadCmd, "auto-backup.sh >/dev/null && [ $rc -eq 0 ]") {
		t.Errorf("esxi reload must end with the backup and then the rhttpproxy status: %q", esxi.ReloadCmd)
	}

	unifi := Presets["unifi"]
	if unifi.CertPath != "/data/unifi-core/config/unifi-core.crt" || unifi.KeyPath != "/data/unifi-core/config/unifi-core.key" ||
		unifi.ReloadCmd != "systemctl restart unifi-core" {
		t.Errorf("unifi %+v", unifi)
	}

	qnap := Presets["qnap"]
	if qnap.CombinedPath != "/etc/stunnel/stunnel.pem" || qnap.ChainPath != "/etc/stunnel/uca.pem" ||
		qnap.ReloadCmd != "/etc/init.d/Qthttpd.sh restart; /etc/init.d/thttpd.sh restart; /etc/init.d/stunnel.sh restart" {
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
	cmd := strings.ReplaceAll(Presets["webmin"].ReloadCmd, "/etc/webmin/miniserv.conf", conf)
	cmd = strings.ReplaceAll(cmd, "systemctl restart webmin", "true")
	for i := 0; i < 2; i++ {
		if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	b, _ := os.ReadFile(conf)
	want := "port=10000\nssl=1\nkeyfile=/etc/webmin/certpush-key.pem\ncertfile=/etc/webmin/certpush-cert.pem\nextracas=/etc/webmin/certpush-chain.pem\n"
	if string(b) != want {
		t.Fatalf("miniserv.conf:\n%s", b)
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
