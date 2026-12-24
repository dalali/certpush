package traefik

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestConfigEnvironmentAndAddressValidation(t *testing.T) {
	for key, value := range map[string]string{
		"HOST": "proxy.example.test", "PORT": "", "USER": "admin",
		"PASSWORD": "fixture-password", "KEY_FILE": "", "KNOWN_HOSTS": "",
		"CONFIG_FILE": "/watched/managed.yml", "CERT_DIR": "/data/certs",
		"SERVICE_CERT_DIR": "", "VERIFY_ADDR": "[::1]:443",
	} {
		t.Setenv("CERTPUSH_TRAEFIK_"+key, value)
	}
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if d.ssh.Host != "proxy.example.test:22" || d.Address() != "[::1]:443" || d.cfg.ServiceCertDir != cfg.CertDir {
		t.Fatal("environment defaults or IPv6 verification address weren't preserved")
	}
	for name, alter := range map[string]func(*Config){
		"no credentials":   func(c *Config) { c.Password = "" },
		"conflicting port": func(c *Config) { c.Host, c.Port = "proxy.example.test:2222", "22" },
		"unsafe SSH host":  func(c *Config) { c.Host = "proxy.example.test/hidden" },
		"SSH port range":   func(c *Config) { c.Port = "65536" },
		"no verify port":   func(c *Config) { c.VerifyAddr = "proxy.example.test" },
		"verify port zero": func(c *Config) { c.VerifyAddr = "proxy.example.test:0" },
		"not YAML":         func(c *Config) { c.ConfigFile = "/watched/managed.conf" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := cfg
			alter(&bad)
			if _, err := New(bad); err == nil {
				t.Fatal("accepted an invalid configuration")
			}
		})
	}
	t.Setenv("CERTPUSH_TRAEFIK_VERIFY_ADDR", "")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("environment parsing accepted a missing verification address")
	}
}

func TestInstallSSHFailureDoesNotRunCommands(t *testing.T) {
	s := sshxtest.Start(t)
	cfg := testConfig(t, s)
	leaf, key := testcert.SelfSigned("proxy.example.test")
	pair := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := d.Install(ctx, pair); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected caller cancellation: %v", err)
	}
	cfg.Password = "fixture-wrong-password"
	d, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(t.Context(), pair); err == nil || err.Error() != "traefik: SSH connection failed; check credentials and known hosts" {
		t.Fatalf("expected a sanitized connection error: %v", err)
	}
	cfg.Password = "pw"
	cfg.KnownHostsFile = filepath.Join(t.TempDir(), "empty_known_hosts")
	if err := os.WriteFile(cfg.KnownHostsFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	d, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var refusal *knownhosts.KeyError
	err = d.Install(t.Context(), pair)
	if !errors.As(err, &refusal) || err.Error() != "traefik: SSH host key did not match known hosts" {
		t.Fatalf("expected a safe error preserving the host-key refusal type: %v", err)
	}
	if len(s.Execs()) != 0 {
		t.Fatal("an unsuccessful connection ran a command")
	}
}

// The static refusal uses a synthetic shell response, not a device log.
// The watched YAML points to the paired files documented at:
// https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-certificates/
func TestInstallStagingErrorReportsUnconfirmedCleanup(t *testing.T) {
	leaf, key := testcert.SelfSigned("proxy.example.test")
	pair := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, file := range []string{"chain.pem", "key.pem"} {
		t.Run(file, func(t *testing.T) {
			s := sshxtest.Start(t)
			d, err := New(testConfig(t, s))
			if err != nil {
				t.Fatal(err)
			}
			const detail = "synthetic upstream detail"
			s.OnExec = func(cmd, _ string) (string, uint32) {
				if strings.HasPrefix(cmd, "rm -f ") {
					return detail, 1
				}
				if strings.Contains(cmd, " && mv -f ") {
					t.Error("unexpected publish after upload failure")
					return "", 1
				}
				return "", 0
			}
			upload := d.upload
			d.upload = func(client *ssh.Client, name string, data []byte, mode os.FileMode) error {
				if strings.HasSuffix(name, "/"+file) {
					return errors.New(detail)
				}
				return upload(client, name, data, mode)
			}
			err = d.Install(t.Context(), pair)
			want := map[string]string{"chain.pem": "stage certificate chain", "key.pem": "stage private key"}[file]
			if err == nil || !strings.Contains(err.Error(), want) ||
				!strings.Contains(err.Error(), "could not confirm cleanup of the aborted generation") ||
				strings.Contains(err.Error(), detail) {
				t.Fatalf("expected sanitized staging and cleanup errors: %v", err)
			}
			calls := s.Execs()
			if len(calls) != 3 || !strings.HasPrefix(calls[2].Cmd, "rm -f ") ||
				!strings.Contains(calls[2].Cmd, "/key.pem") || !strings.Contains(calls[2].Cmd, ownerMarker) {
				t.Fatal("did not attempt cleanup of the aborted generation")
			}
		})
	}
}
