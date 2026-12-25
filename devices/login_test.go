package devices

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// sshLoginEnv has the settings each SSH provider needs besides its login.
var sshLoginEnv = map[string]map[string]string{
	"CERTPUSH_SSH_":           {"CERT_PATH": "/etc/ssl/c.pem", "KEY_PATH": "/etc/ssl/k.pem", "RELOAD_CMD": "true", "HTTPS_ADDR": "web.example.test:443"},
	"CERTPUSH_ARUBACX_":       {"TA_PROFILE": "lab"},
	"CERTPUSH_TRAEFIK_":       {"CONFIG_FILE": "/etc/traefik/dynamic/certpush.yml", "CERT_DIR": "/etc/traefik/certs", "VERIFY_ADDR": "web.example.test:443"},
	"CERTPUSH_CISCOASA_":      {"INTERFACES": "outside"},
	"CERTPUSH_CISCOIOSXE_":    {},
	"CERTPUSH_MIKROTIK_":      {},
	"CERTPUSH_FORTIGATE_SSH_": {},
}

// Every upload provider that works over SSH can try its login before a
// certificate is ordered, and changes nothing by it. Building the list from
// the settings keeps a new SSH provider from being forgotten.
func TestSSHProvidersCheckTheLogin(t *testing.T) {
	srv := sshxtest.Start(t)
	var key ssh.PublicKey
	c, err := ssh.Dial("tcp", srv.Addr, &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.Password("pw")},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { key = k; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	known := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(known, []byte(knownhosts.Line([]string{srv.Addr}, key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	checked := 0
	for _, i := range List() {
		prefix := ""
		for _, v := range i.EnvVars {
			if at := strings.Index(v, "KNOWN_HOSTS"); at > 0 {
				prefix = v[:at]
			}
		}
		if prefix == "" || i.Kind != "upload" {
			continue
		}
		t.Run(i.Name, func(t *testing.T) {
			more, ok := sshLoginEnv[prefix]
			if !ok {
				t.Fatalf("no settings for %s in sshLoginEnv: add them, and CheckLogin to the provider", prefix)
			}
			t.Setenv("CERTPUSH_FORTIGATE_URL", "https://fw01.example.test")
			for k, v := range more {
				t.Setenv(prefix+k, v)
			}
			t.Setenv(prefix+"HOST", srv.Addr)
			t.Setenv(prefix+"USER", "admin")
			t.Setenv(prefix+"KNOWN_HOSTS", known)
			for _, pw := range []string{"pw", "not-the-password"} {
				t.Setenv(prefix+"PASSWORD", pw)
				d, err := NewFromEnv(i.Name)
				if err != nil {
					t.Fatal(err)
				}
				lc, ok := d.(certpush.LoginChecker)
				if !ok {
					t.Fatal("works over SSH but isn't a certpush.LoginChecker")
				}
				err = lc.CheckLogin(context.Background())
				if pw == "pw" && err != nil {
					t.Fatalf("a good login failed: %v", err)
				}
				if pw != "pw" && (err == nil || strings.Contains(err.Error(), pw)) {
					t.Fatalf("want an error without the password in it, got %v", err)
				}
			}
			checked++
		})
	}
	if checked < 20 {
		t.Errorf("only %d SSH providers were checked", checked)
	}
	if n := len(srv.Execs()) + len(srv.Lines()); n != 0 {
		t.Errorf("trying the login ran %d commands", n)
	}
}

// With the API token alone, FortiGate has no SSH login to try.
func TestFortiGateWithoutSSHLogin(t *testing.T) {
	t.Setenv("CERTPUSH_FORTIGATE_URL", "https://fw01.example.test")
	t.Setenv("CERTPUSH_FORTIGATE_TOKEN", "fake-token")
	d, err := NewFromEnv("fortigate")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.(certpush.LoginChecker).CheckLogin(context.Background()); err != nil {
		t.Fatal(err)
	}
}
