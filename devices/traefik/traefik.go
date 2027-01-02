// Package traefik publishes a dedicated dynamic TLS configuration for Traefik's
// file provider over SSH. The provider must watch the parent directory, not
// a bind-mounted individual file. Use one publisher per managed YAML file.
// The SSH user creates mode-0700 directories and mode-0600 private keys;
// Traefik must run as that user or be granted equivalent read/traverse
// permissions. A publish confirms the YAML rename, not Traefik's reload:
// verify the served certificate before assuming the new key is live.
// After a confirmed publish, cleanup keeps the new generation and the
// immediately previous one; it leaves other publishers' files alone and
// skips pruning if the previous file or this publication is uncertain.
package traefik

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/sshx"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Config selects the SSH server, a dedicated watched YAML file, and where
// Traefik sees the versioned certificate directory.
type Config struct {
	Host, Port, User, Password, KeyFile, KnownHostsFile string
	ConfigFile, CertDir, ServiceCertDir, VerifyAddr     string
}

var EnvVars = []string{"CERTPUSH_TRAEFIK_HOST", "CERTPUSH_TRAEFIK_PORT (optional)", "CERTPUSH_TRAEFIK_USER", "CERTPUSH_TRAEFIK_PASSWORD or CERTPUSH_TRAEFIK_KEY_FILE", "CERTPUSH_TRAEFIK_KNOWN_HOSTS (optional)", "CERTPUSH_TRAEFIK_CONFIG_FILE", "CERTPUSH_TRAEFIK_CERT_DIR", "CERTPUSH_TRAEFIK_SERVICE_CERT_DIR (optional)", "CERTPUSH_TRAEFIK_VERIFY_ADDR"}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("traefik", "TRAEFIK")
	c := Config{Host: r.Str("HOST", true), Port: r.Str("PORT", false), User: r.Str("USER", true), Password: r.Str("PASSWORD", false), KeyFile: r.Str("KEY_FILE", false), KnownHostsFile: r.Str("KNOWN_HOSTS", false), ConfigFile: r.Str("CONFIG_FILE", true), CertDir: r.Str("CERT_DIR", true), ServiceCertDir: r.Str("SERVICE_CERT_DIR", false), VerifyAddr: r.Str("VERIFY_ADDR", true)}
	return c, r.Err()
}

type Device struct {
	cfg    Config
	ssh    sshx.Config
	upload func(*ssh.Client, string, []byte, os.FileMode) error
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
	} else {
		host = sshx.UnbracketIPv6Host(host)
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
	return &Device{cfg: c, upload: sshx.SCPUpload, ssh: sshx.Config{Host: net.JoinHostPort(host, c.Port), User: c.User, Password: c.Password, KeyFile: c.KeyFile, KnownHosts: c.KnownHostsFile}}, nil
}
func (d *Device) Name() string    { return "traefik" }
func (d *Device) Address() string { return d.cfg.VerifyAddr }

// sshConnectError preserves typed errors without publishing remote SSH
// diagnostics (which have no place in certpush logs).
type sshConnectError struct {
	reason string
	cause  error
}

func (e sshConnectError) Error() string { return e.reason }
func (e sshConnectError) Unwrap() error { return e.cause }

const ownership = "# certpush-managed Traefik TLS file"
const ownerMarker = ".certpush-owner"

var generationName = regexp.MustCompile(`^certpush-[0-9a-f]{32}$`)

func dynamicConfig(dir string) string {
	// The File provider consumes paths, not inline PEM:
	// https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-certificates/
	return fmt.Sprintf("%s\ntls:\n  certificates:\n    - certFile: %q\n      keyFile: %q\n", ownership, path.Join(dir, "chain.pem"), path.Join(dir, "key.pem"))
}

// previousGeneration accepts only this provider's exact generated YAML
// with both paths in one generation of the configured Traefik-visible root.
func previousGeneration(content, root string) (string, bool) {
	if content == "" {
		return "", true // no previous file
	}
	parts := strings.Split(content, "\n")
	if len(parts) != 6 {
		return "", false
	}
	const keyField = "      keyFile: "
	value, ok := strings.CutPrefix(parts[4], keyField)
	if !ok {
		return "", false
	}
	key, err := strconv.Unquote(value)
	if err != nil {
		return "", false
	}
	dir := path.Dir(key)
	generation := path.Base(dir)
	if !generationName.MatchString(generation) || path.Dir(dir) != root || content != dynamicConfig(dir) {
		return "", false
	}
	return generation, true
}

func pruneCommand(root, target, visible, current, previous string) string {
	q := sshx.Quote
	pattern := "certpush-" + strings.Repeat("[0123456789abcdef]", 32)
	// The current file must still refer to this publication, and each
	// candidate's marker must match this exact managed YAML destination.
	// Do not follow symlinks or recursively delete unexpected extra files.
	return "test ! -L " + q(target) + " && grep -Fxq " + q("      keyFile: "+strconv.Quote(path.Join(visible, "key.pem"))) + " " + q(target) +
		" || exit 0; LC_ALL=C; export LC_ALL; for p in " + q(root) + `/certpush-*; do n=${p##*/}; case "$n" in ` + pattern +
		`) ;; *) continue ;; esac; [ "$n" != ` + q(current) + ` ] && [ "$n" != ` + q(previous) +
		` ] && [ -d "$p" ] && [ ! -L "$p" ] && [ -f "$p/` + ownerMarker + `" ] && [ ! -L "$p/` + ownerMarker +
		`" ] && grep -Fxq ` + q(target) + ` "$p/` + ownerMarker + `" || continue; rm -f "$p/key.pem" "$p/chain.pem" "$p/` +
		ownerMarker + `" && rmdir "$p"; done`
}

func (d *Device) Install(ctx context.Context, c certpush.Certificate) (retErr error) {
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
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var hostKey *knownhosts.KeyError
		if errors.As(err, &hostKey) {
			return sshConnectError{"traefik: SSH host key did not match known hosts", err}
		}
		return sshConnectError{"traefik: SSH connection failed; check credentials and known hosts", err}
	}
	defer client.Close()
	q := sshx.Quote
	target := q(d.cfg.ConfigFile)
	check := "test ! -L " + target + " && ( test ! -e " + target + " || ( test -f " + target + " && grep -Fxq " + q(ownership) + " " + target + " ) )"
	before, err := sshx.Run(client, check+" && if test -f "+target+"; then head -c 4097 "+target+"; fi", nil)
	if err != nil {
		return prepublishFailure(ctx, "configuration target check failed (not absent or certpush-managed, or unreadable)", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previous, mayPrune := previousGeneration(before, d.cfg.ServiceCertDir)
	marker := path.Join(certDir, ownerMarker)
	// Only this shell knows that mkdir succeeded. If the marker write
	// fails, remove just that marker and the empty directory before
	// returning the write's failure. Never clean up after a failed mkdir
	// or try again over SSH when the staging command's reply is lost.
	create := "umask 077; mkdir " + q(certDir) + " && { printf '%s\\n' " + target + " > " + q(marker) +
		" || { marker_rc=$?; rm -f " + q(marker) + " && rmdir " + q(certDir) + "; exit \"$marker_rc\"; }; }"
	if _, err = sshx.Run(client, create, nil); err != nil {
		return prepublishFailure(ctx, "could not create staged certificate directory (staging directory may remain; nothing published)", err)
	}
	publishAttempted := false
	defer func() {
		if !publishAttempted {
			// Once a rename has been attempted the outcome may be unknown:
			// never remove files that could have become the live generation.
			// Cancelled SSH operations close their connection. Use a separate
			// bounded connection for cleanup, even when the caller cancelled.
			_ = client.Close()
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
			defer cancel()
			clean, err := sshx.Dial(cleanupCtx, d.ssh)
			if err == nil {
				defer clean.Close()
				files := []string{q(stage), q(path.Join(certDir, "key.pem")), q(path.Join(certDir, "chain.pem")), q(marker)}
				_, err = sshx.Run(clean, "rm -f "+strings.Join(files, " ")+" && rmdir "+q(certDir), nil)
			}
			if err != nil {
				retErr = errors.Join(retErr, errors.New("traefik: could not confirm cleanup of the aborted generation"))
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = d.upload(client, path.Join(certDir, "chain.pem"), chain, 0644); err != nil {
		return prepublishFailure(ctx, "could not stage certificate chain", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = d.upload(client, path.Join(certDir, "key.pem"), c.KeyPEM, 0600); err != nil {
		return prepublishFailure(ctx, "could not stage private key", err)
	}
	// The TLS file provider consumes file paths, not inline PEM:
	// https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-certificates/
	// Watch the directory so a same-directory rename triggers a new snapshot:
	// https://doc.traefik.io/traefik/reference/install-configuration/providers/others/file/
	yaml := dynamicConfig(visible)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = d.upload(client, stage, []byte(yaml), 0644); err != nil {
		return prepublishFailure(ctx, "could not stage dynamic configuration", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	publishAttempted = true
	cmd := check + " && mv -f " + q(stage) + " " + target
	if _, err = sshx.Run(client, cmd, nil); err != nil {
		return publishUnknown(ctx, err)
	}
	if mayPrune {
		_, _ = sshx.Run(client, pruneCommand(d.cfg.CertDir, d.cfg.ConfigFile, visible, generation, previous), nil)
	}
	return nil
}
