// Package traefik publishes a dedicated dynamic TLS configuration for Traefik's
// file provider over SSH. The provider must watch the parent directory, not
// a bind-mounted individual file.
package traefik

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/sshx"
)

// Config selects the SSH server, a dedicated watched YAML file, and where
// Traefik sees the versioned certificate directory.
type Config struct {
	Host, Port, User, Password, KeyFile, KnownHostsFile string
	ConfigFile, CertDir, ServiceCertDir, VerifyAddr     string
}

var EnvVars = []string{"CERTPUSH_TRAEFIK_HOST", "CERTPUSH_TRAEFIK_PORT (optional)", "CERTPUSH_TRAEFIK_USER", "CERTPUSH_TRAEFIK_PASSWORD or CERTPUSH_TRAEFIK_KEY_FILE", "CERTPUSH_TRAEFIK_KNOWN_HOSTS_FILE (optional)", "CERTPUSH_TRAEFIK_CONFIG_FILE", "CERTPUSH_TRAEFIK_CERT_DIR", "CERTPUSH_TRAEFIK_SERVICE_CERT_DIR (optional)", "CERTPUSH_TRAEFIK_VERIFY_ADDR"}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("traefik", "TRAEFIK")
	c := Config{Host: r.Str("HOST", true), Port: r.Str("PORT", false), User: r.Str("USER", true), Password: r.Str("PASSWORD", false), KeyFile: r.Str("KEY_FILE", false), KnownHostsFile: r.Str("KNOWN_HOSTS_FILE", false), ConfigFile: r.Str("CONFIG_FILE", true), CertDir: r.Str("CERT_DIR", true), ServiceCertDir: r.Str("SERVICE_CERT_DIR", false), VerifyAddr: r.Str("VERIFY_ADDR", true)}
	return c, r.Err()
}

type Device struct {
	cfg Config
	ssh sshx.Config
}

var _ certpush.Uploader = (*Device)(nil)
var safePath = regexp.MustCompile(`^/[A-Za-z0-9/_.-]+$`)

func validPath(s string) bool { return safePath.MatchString(s) && path.Clean(s) == s }
func validPort(s string) bool { i, e := strconv.Atoi(s); return e == nil && i >= 1 && i <= 65535 }

func New(c Config) (*Device, error) {
	if c.Host == "" || c.User == "" || (c.Password == "" && c.KeyFile == "") {
		return nil, errors.New("traefik: SSH host, user and credentials are required")
	}
	host := c.Host
	if h, p, err := net.SplitHostPort(host); err == nil {
		if c.Port != "" && c.Port != p {
			return nil, errors.New("traefik: conflicting SSH ports")
		}
		host, c.Port = h, p
	}
	if c.Port == "" {
		c.Port = "22"
	}
	if host == "" || !validPort(c.Port) || strings.ContainsAny(host, " /?#\t\r\n") {
		return nil, errors.New("traefik: invalid SSH address")
	}
	h, p, err := net.SplitHostPort(c.VerifyAddr)
	if err != nil || h == "" || strings.ContainsAny(h, " /?#\t\r\n") || !validPort(p) {
		return nil, errors.New("traefik: verification address must be host:port")
	}
	if c.ServiceCertDir == "" {
		c.ServiceCertDir = c.CertDir
	}
	if !validPath(c.ConfigFile) || !validPath(c.CertDir) || !validPath(c.ServiceCertDir) || (path.Ext(c.ConfigFile) != ".yaml" && path.Ext(c.ConfigFile) != ".yml") {
		return nil, errors.New("traefik: require clean absolute directories and a dedicated .yaml or .yml file")
	}
	return &Device{cfg: c, ssh: sshx.Config{Host: net.JoinHostPort(host, c.Port), User: c.User, Password: c.Password, KeyFile: c.KeyFile, KnownHosts: c.KnownHostsFile}}, nil
}
func (d *Device) Name() string    { return "traefik" }
func (d *Device) Address() string { return d.cfg.VerifyAddr }

const ownership = "# certpush-managed Traefik TLS file"

func (d *Device) Install(ctx context.Context, c certpush.Certificate) error {
	chain := c.FullChain()
	if _, err := tls.X509KeyPair(chain, c.KeyPEM); err != nil {
		return errors.New("traefik: require a valid certificate and matching PEM key")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errors.New("traefik: could not generate staging name")
	}
	generation := "certpush-" + hex.EncodeToString(nonce[:])
	certDir := path.Join(d.cfg.CertDir, generation)
	visible := path.Join(d.cfg.ServiceCertDir, generation)
	stage := path.Join(path.Dir(d.cfg.ConfigFile), "."+generation+".tmp")
	client, err := sshx.Dial(ctx, d.ssh)
	if err != nil {
		return errors.New("traefik: SSH connection failed; check credentials and known hosts")
	}
	defer client.Close()
	q := sshx.Quote
	target := q(d.cfg.ConfigFile)
	check := "test ! -L " + target + " && ( test ! -e " + target + " || ( test -f " + target + " && grep -Fxq " + q(ownership) + " " + target + " ) )"
	if _, err = sshx.Run(client, check, nil); err != nil {
		return errors.New("traefik: configuration target is not absent or certpush-managed")
	}
	if _, err = sshx.Run(client, "umask 077; mkdir "+q(certDir), nil); err != nil {
		return errors.New("traefik: could not create staged certificate directory")
	}
	publishAttempted := false
	defer func() {
		if !publishAttempted {
			// Once a rename has been attempted the outcome may be unknown:
			// never remove files that could have become the live generation.
			files := []string{q(stage), q(path.Join(certDir, "key.pem")), q(path.Join(certDir, "chain.pem"))}
			_, _ = sshx.Run(client, "rm -f "+strings.Join(files, " ")+"; rmdir "+q(certDir), nil)
		}
	}()
	if err = sshx.SCPUpload(client, path.Join(certDir, "chain.pem"), chain, 0644); err != nil {
		return errors.New("traefik: could not stage certificate chain")
	}
	if err = sshx.SCPUpload(client, path.Join(certDir, "key.pem"), c.KeyPEM, 0600); err != nil {
		return errors.New("traefik: could not stage private key")
	}
	// The TLS file provider consumes file paths, not inline PEM:
	// https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-certificates/
	// Watch the directory so a same-directory rename triggers a new snapshot:
	// https://doc.traefik.io/traefik/reference/install-configuration/providers/others/file/
	yaml := fmt.Sprintf("%s\ntls:\n  certificates:\n    - certFile: %q\n      keyFile: %q\n", ownership, path.Join(visible, "chain.pem"), path.Join(visible, "key.pem"))
	if err = sshx.SCPUpload(client, stage, []byte(yaml), 0644); err != nil {
		return errors.New("traefik: could not stage dynamic configuration")
	}
	publishAttempted = true
	cmd := check + " && mv -f " + q(stage) + " " + target
	if _, err = sshx.Run(client, cmd, nil); err != nil {
		return errors.New("traefik: could not publish dedicated configuration; ensure the target is absent or certpush-managed")
	}
	return nil
}
