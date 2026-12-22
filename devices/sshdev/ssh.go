// Package sshdev installs a certificate on any host reachable over SSH: it
// writes the certificate chain and key to the given paths and runs a reload
// command. It covers Linux servers, NAS boxes and appliances with a shell.
package sshdev

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/dalali/certpush"
)

// Config holds the settings for one host.
type Config struct {
	// Host is host or host:port (port 22 by default).
	Host string
	User string
	// KeyFile is a private key for authentication. Password is used if empty.
	KeyFile  string
	Password string
	// KnownHosts is a known_hosts file used to check the host key.
	// Defaults to ~/.ssh/known_hosts.
	KnownHosts string
	// InsecureHostKey skips the host key check. Not recommended.
	InsecureHostKey bool
	// CertPath and KeyPath are where the full chain and key are written.
	CertPath string
	KeyPath  string
	// ReloadCmd runs after the files are written, for example
	// "systemctl reload nginx".
	ReloadCmd string
	// HTTPSAddr is where the host serves the certificate, for Verify.
	// Defaults to the SSH host on port 443.
	HTTPSAddr string
}

// Env variable names.
const (
	EnvHost            = "CERTPUSH_SSH_HOST"
	EnvUser            = "CERTPUSH_SSH_USER"
	EnvKeyFile         = "CERTPUSH_SSH_KEY_FILE"
	EnvPassword        = "CERTPUSH_SSH_PASSWORD"
	EnvKnownHosts      = "CERTPUSH_SSH_KNOWN_HOSTS"
	EnvInsecureHostKey = "CERTPUSH_SSH_INSECURE_HOST_KEY"
	EnvCertPath        = "CERTPUSH_SSH_CERT_PATH"
	EnvKeyPath         = "CERTPUSH_SSH_KEY_PATH"
	EnvReloadCmd       = "CERTPUSH_SSH_RELOAD_CMD"
	EnvHTTPSAddr       = "CERTPUSH_SSH_HTTPS_ADDR"
)

// ConfigFromEnv reads the CERTPUSH_SSH_* variables.
func ConfigFromEnv() (Config, error) {
	c := Config{
		Host:       os.Getenv(EnvHost),
		User:       os.Getenv(EnvUser),
		KeyFile:    os.Getenv(EnvKeyFile),
		Password:   os.Getenv(EnvPassword),
		KnownHosts: os.Getenv(EnvKnownHosts),
		CertPath:   os.Getenv(EnvCertPath),
		KeyPath:    os.Getenv(EnvKeyPath),
		ReloadCmd:  os.Getenv(EnvReloadCmd),
		HTTPSAddr:  os.Getenv(EnvHTTPSAddr),
	}
	if v := os.Getenv(EnvInsecureHostKey); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("ssh: %s: %w", EnvInsecureHostKey, err)
		}
		c.InsecureHostKey = b
	}
	var missing []string
	for _, kv := range [][2]string{{EnvHost, c.Host}, {EnvUser, c.User}, {EnvCertPath, c.CertPath}, {EnvKeyPath, c.KeyPath}} {
		if kv[1] == "" {
			missing = append(missing, kv[0])
		}
	}
	if c.KeyFile == "" && c.Password == "" {
		missing = append(missing, EnvKeyFile+" or "+EnvPassword)
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("ssh: missing settings: %s", strings.Join(missing, ", "))
	}
	return c, nil
}

// Device is a host reachable over SSH.
type Device struct{ cfg Config }

var _ certpush.Uploader = (*Device)(nil)

// New returns an SSH device.
func New(cfg Config) (*Device, error) {
	if cfg.Host == "" || cfg.User == "" || cfg.CertPath == "" || cfg.KeyPath == "" {
		return nil, fmt.Errorf("ssh: host, user, cert path and key path are required")
	}
	return &Device{cfg: cfg}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "ssh" }

func (d *Device) sshAddr() string {
	if _, _, err := net.SplitHostPort(d.cfg.Host); err == nil {
		return d.cfg.Host
	}
	return net.JoinHostPort(d.cfg.Host, "22")
}

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	host, _, err := net.SplitHostPort(d.sshAddr())
	if err != nil {
		host = d.cfg.Host
	}
	return net.JoinHostPort(host, "443")
}

func (d *Device) clientConfig() (*ssh.ClientConfig, error) {
	var auth []ssh.AuthMethod
	if d.cfg.KeyFile != "" {
		pem, err := os.ReadFile(d.cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("ssh: read key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(pem)
		if err != nil {
			return nil, fmt.Errorf("ssh: parse key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if d.cfg.Password != "" {
		auth = append(auth, ssh.Password(d.cfg.Password))
	}
	var hostKey ssh.HostKeyCallback
	if d.cfg.InsecureHostKey {
		hostKey = ssh.InsecureIgnoreHostKey() //nolint:gosec // explicit opt-in
	} else {
		path := d.cfg.KnownHosts
		if path == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			path = home + "/.ssh/known_hosts"
		}
		cb, err := knownhosts.New(path)
		if err != nil {
			return nil, fmt.Errorf("ssh: known_hosts: %w", err)
		}
		hostKey = cb
	}
	return &ssh.ClientConfig{User: d.cfg.User, Auth: auth, HostKeyCallback: hostKey, Timeout: 20 * time.Second}, nil
}

// Install writes the chain and key and runs the reload command.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("ssh: a private key is required")
	}
	cc, err := d.clientConfig()
	if err != nil {
		return err
	}
	client, err := ssh.Dial("tcp", d.sshAddr(), cc)
	if err != nil {
		return fmt.Errorf("ssh: connect: %w", err)
	}
	defer client.Close()
	go func() {
		<-ctx.Done()
		client.Close()
	}()

	if err := run(client, "umask 077 && cat > "+shellQuote(d.cfg.KeyPath), cert.KeyPEM); err != nil {
		return fmt.Errorf("ssh: write key: %w", err)
	}
	if err := run(client, "cat > "+shellQuote(d.cfg.CertPath), cert.FullChain()); err != nil {
		return fmt.Errorf("ssh: write certificate: %w", err)
	}
	if d.cfg.ReloadCmd != "" {
		if err := run(client, d.cfg.ReloadCmd, nil); err != nil {
			return fmt.Errorf("ssh: reload: %w", err)
		}
	}
	return nil
}

func run(client *ssh.Client, cmd string, stdin []byte) error {
	s, err := client.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	if stdin != nil {
		s.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	s.Stderr = &stderr
	if err := s.Run(cmd); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// shellQuote quotes a path for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}
