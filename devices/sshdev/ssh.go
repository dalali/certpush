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
	"github.com/dalali/certpush/internal/sshx"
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
	// Defaults to the SSH host on port 443 (or the preset's port).
	HTTPSAddr string
	// CombinedPath, when set, gets one file with the key and the full chain,
	// for software that reads both from a single PEM file.
	CombinedPath string
	// CombinedCertFirst puts the chain before the key in CombinedPath.
	CombinedCertFirst bool
	// ChainPath, when set, gets the intermediates on their own.
	ChainPath string
	// Preset is the preset name, if the device was built from one.
	Preset string
	// HTTPSPort is the default port for Address. Default 443.
	HTTPSPort string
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
	missing = filterPaths(missing, c)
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
	if cfg.Host == "" || cfg.User == "" {
		return nil, fmt.Errorf("ssh: host and user are required")
	}
	if cfg.CombinedPath == "" && (cfg.CertPath == "" || cfg.KeyPath == "") {
		return nil, fmt.Errorf("ssh: cert path and key path (or a combined path) are required")
	}
	if (cfg.CertPath == "") != (cfg.KeyPath == "") {
		return nil, fmt.Errorf("ssh: set both cert path and key path, or neither")
	}
	return &Device{cfg: cfg}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string {
	if d.cfg.Preset != "" {
		return d.cfg.Preset
	}
	return "ssh"
}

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
	port := d.cfg.HTTPSPort
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(host, port)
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
		pw := d.cfg.Password
		// Many servers only take a password through keyboard-interactive.
		auth = append(auth, ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			out := make([]string, len(qs))
			for i := range qs {
				out[i] = pw
			}
			return out, nil
		}))
	}
	var hostKey ssh.HostKeyCallback
	var algos []string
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
		algos = sshx.HostKeyAlgorithms(cb, d.sshAddr())
	}
	return &ssh.ClientConfig{User: d.cfg.User, Auth: auth, HostKeyCallback: hostKey, HostKeyAlgorithms: algos, Timeout: 20 * time.Second}, nil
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

	if d.cfg.KeyPath != "" {
		if err := run(client, "umask 077 && cat > "+shellQuote(d.cfg.KeyPath), cert.KeyPEM); err != nil {
			return fmt.Errorf("ssh: write key: %w", err)
		}
		if err := run(client, "cat > "+shellQuote(d.cfg.CertPath), cert.FullChain()); err != nil {
			return fmt.Errorf("ssh: write certificate: %w", err)
		}
	}
	if d.cfg.CombinedPath != "" {
		combined := d.cfg.CombinedPath
		if strings.Contains(combined, "{hostname}") {
			out, err := output(client, "hostname -s 2>/dev/null || hostname")
			if err != nil || strings.TrimSpace(out) == "" {
				return fmt.Errorf("ssh: read host name for %s: %v", combined, err)
			}
			combined = strings.ReplaceAll(combined, "{hostname}", strings.TrimSpace(out))
		}
		var both []byte
		if d.cfg.CombinedCertFirst {
			both = joinPEM(cert.FullChain(), cert.KeyPEM)
		} else {
			both = joinPEM(cert.KeyPEM, cert.FullChain())
		}
		if err := run(client, "umask 077 && cat > "+shellQuote(combined), both); err != nil {
			return fmt.Errorf("ssh: write combined file: %w", err)
		}
	}
	if d.cfg.ChainPath != "" {
		_, chain := certpush.SplitLeaf(cert.FullChain())
		if len(chain) > 0 {
			if err := run(client, "cat > "+shellQuote(d.cfg.ChainPath), chain); err != nil {
				return fmt.Errorf("ssh: write chain: %w", err)
			}
		}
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

func output(client *ssh.Client, cmd string) (string, error) {
	s, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	b, err := s.Output(cmd)
	return string(b), err
}

// shellQuote quotes a path for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func joinPEM(a, b []byte) []byte {
	out := append([]byte{}, bytes.TrimSpace(a)...)
	out = append(out, '\n')
	out = append(out, bytes.TrimSpace(b)...)
	return append(out, '\n')
}

// filterPaths drops the cert and key path from the missing list when a
// combined path is set instead.
func filterPaths(missing []string, c Config) []string {
	if c.CombinedPath == "" {
		return missing
	}
	var out []string
	for _, m := range missing {
		if m != EnvCertPath && m != EnvKeyPath {
			out = append(out, m)
		}
	}
	return out
}
