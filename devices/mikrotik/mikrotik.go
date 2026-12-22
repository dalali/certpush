// Package mikrotik installs a certificate on a MikroTik RouterOS 7 device
// over SSH: it copies the certificate and key with SCP, imports them under a
// new name, points the www-ssl service (and optionally api-ssl) at it, then
// removes the copied files and older certpush certificates.
package mikrotik

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/sshx"
)

// Config holds the settings for one router.
type Config struct {
	SSH sshx.Config
	// NamePrefix names imported certificates. Default "certpush".
	NamePrefix string
	// APISSL also points the api-ssl service at the certificate.
	APISSL bool
	// HTTPSAddr is where the router serves HTTPS; default host:443.
	HTTPSAddr string
	now       func() time.Time
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_MIKROTIK_HOST", "CERTPUSH_MIKROTIK_USER", "CERTPUSH_MIKROTIK_KEY_FILE or CERTPUSH_MIKROTIK_PASSWORD",
	"CERTPUSH_MIKROTIK_KNOWN_HOSTS (optional)", "CERTPUSH_MIKROTIK_INSECURE_HOST_KEY (optional)",
	"CERTPUSH_MIKROTIK_NAME_PREFIX (optional, default certpush)", "CERTPUSH_MIKROTIK_API_SSL (optional)",
	"CERTPUSH_MIKROTIK_HTTPS_ADDR (optional)"}

// ConfigFromEnv reads the CERTPUSH_MIKROTIK_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("mikrotik", "MIKROTIK")
	c := Config{
		SSH: sshx.Config{
			Host: r.Str("HOST", true), User: r.Str("USER", true),
			Password: r.Str("PASSWORD", false), KeyFile: r.Str("KEY_FILE", false),
			KnownHosts: r.Str("KNOWN_HOSTS", false), InsecureHostKey: r.Bool("INSECURE_HOST_KEY", false),
		},
		NamePrefix: r.Default("NAME_PREFIX", "certpush"),
		APISSL:     r.Bool("API_SSL", false),
		HTTPSAddr:  r.Str("HTTPS_ADDR", false),
	}
	if err := r.Err(); err != nil {
		return c, err
	}
	if c.SSH.Password == "" && c.SSH.KeyFile == "" {
		return c, fmt.Errorf("mikrotik: missing settings: CERTPUSH_MIKROTIK_KEY_FILE or CERTPUSH_MIKROTIK_PASSWORD")
	}
	return c, nil
}

// Device is a RouterOS device.
type Device struct{ cfg Config }

var _ certpush.Uploader = (*Device)(nil)

// New returns a RouterOS device.
func New(cfg Config) (*Device, error) {
	if cfg.SSH.Host == "" || cfg.SSH.User == "" {
		return nil, fmt.Errorf("mikrotik: host and user are required")
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	if strings.ContainsAny(cfg.NamePrefix, " \"';$[]") {
		return nil, fmt.Errorf("mikrotik: name prefix can only hold letters, digits, - and _")
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	return &Device{cfg: cfg}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "mikrotik" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	return net.JoinHostPort(d.cfg.SSH.Hostname(), "443")
}

// Install copies, imports and activates the certificate.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("mikrotik: a private key is required")
	}
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return fmt.Errorf("mikrotik: %w", err)
	}
	defer client.Close()
	name := d.cfg.NamePrefix + "-" + httpx.Stamp(d.cfg.now())
	certFile, keyFile := name+".crt", name+".key"
	if err := sshx.SCPUpload(client, certFile, cert.FullChain(), 0o600); err != nil {
		return fmt.Errorf("mikrotik: copy certificate: %w", err)
	}
	if err := sshx.SCPUpload(client, keyFile, cert.KeyPEM, 0o600); err != nil {
		return fmt.Errorf("mikrotik: copy key: %w", err)
	}
	cmds := []string{
		fmt.Sprintf(`/certificate import file-name=%s passphrase="" name=%s`, certFile, name),
		fmt.Sprintf(`/certificate import file-name=%s passphrase=""`, keyFile),
		fmt.Sprintf(`/ip service set www-ssl certificate=%s`, name),
	}
	if d.cfg.APISSL {
		cmds = append(cmds, fmt.Sprintf(`/ip service set api-ssl certificate=%s`, name))
	}
	for _, c := range cmds {
		out, err := sshx.Run(client, c, nil)
		if err != nil {
			return fmt.Errorf("mikrotik: %w", err)
		}
		if strings.Contains(strings.ToLower(out), "failure") || strings.Contains(out, "bad command") {
			return fmt.Errorf("mikrotik: %q: %s", c, strings.TrimSpace(out))
		}
	}
	// Tidy up: the copied files, and certificates from earlier runs that no
	// service uses any more. RouterOS refuses to remove one that is in use.
	_, _ = sshx.Run(client, fmt.Sprintf(`/file remove [find where name=%q or name=%q]`, certFile, keyFile), nil)
	_, _ = sshx.Run(client, fmt.Sprintf(`/certificate remove [find where name~"^%s-" and !(name~"^%s")]`, d.cfg.NamePrefix, name), nil)
	return nil
}
