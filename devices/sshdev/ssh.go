// Package sshdev installs a certificate on any host reachable over SSH: it
// writes the certificate chain and key to the given paths and runs a reload
// command. It covers Linux servers, NAS boxes and appliances with a shell.
package sshdev

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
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
	// RSAOnly refuses non-RSA certificates before connecting.
	RSAOnly bool
	// EmptyChain writes ChainPath empty when the certificate has no
	// intermediates, instead of leaving the file as it was.
	EmptyChain bool
	// OperationTimeout bounds the SSH install, including upload and reload,
	// with an independent short budget for recovery. Zero uses five minutes.
	OperationTimeout time.Duration
}

// Env variable names.
const (
	EnvHost             = "CERTPUSH_SSH_HOST"
	EnvUser             = "CERTPUSH_SSH_USER"
	EnvKeyFile          = "CERTPUSH_SSH_KEY_FILE"
	EnvPassword         = "CERTPUSH_SSH_PASSWORD"
	EnvKnownHosts       = "CERTPUSH_SSH_KNOWN_HOSTS"
	EnvInsecureHostKey  = "CERTPUSH_SSH_INSECURE_HOST_KEY"
	EnvCertPath         = "CERTPUSH_SSH_CERT_PATH"
	EnvKeyPath          = "CERTPUSH_SSH_KEY_PATH"
	EnvReloadCmd        = "CERTPUSH_SSH_RELOAD_CMD"
	EnvHTTPSAddr        = "CERTPUSH_SSH_HTTPS_ADDR"
	EnvOperationTimeout = "CERTPUSH_SSH_OPERATION_TIMEOUT"
	// EnvCombinedPath and EnvChainPath set (or, for a preset, override)
	// Config.CombinedPath and Config.ChainPath.
	EnvCombinedPath = "CERTPUSH_SSH_COMBINED_PATH"
	EnvChainPath    = "CERTPUSH_SSH_CHAIN_PATH"
)

// ConfigFromEnv reads the CERTPUSH_SSH_* variables.
func ConfigFromEnv() (Config, error) {
	budget, err := operationTimeoutFromEnv()
	if err != nil {
		return Config{}, err
	}
	c := Config{
		OperationTimeout: budget,
		Host:             os.Getenv(EnvHost),
		User:             os.Getenv(EnvUser),
		KeyFile:          os.Getenv(EnvKeyFile),
		Password:         os.Getenv(EnvPassword),
		KnownHosts:       os.Getenv(EnvKnownHosts),
		CertPath:         os.Getenv(EnvCertPath),
		KeyPath:          os.Getenv(EnvKeyPath),
		ReloadCmd:        os.Getenv(EnvReloadCmd),
		HTTPSAddr:        os.Getenv(EnvHTTPSAddr),

		CombinedPath: os.Getenv(EnvCombinedPath),
		ChainPath:    os.Getenv(EnvChainPath),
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

const defaultOperationTimeout = 5 * time.Minute

func operationTimeoutFromEnv() (time.Duration, error) {
	v := os.Getenv(EnvOperationTimeout)
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("ssh: %s must be a positive duration", EnvOperationTimeout)
	}
	return d, nil
}

// Device is a host reachable over SSH.
type Device struct{ cfg Config }

var (
	_ certpush.Uploader        = (*Device)(nil)
	_ certpush.LoginChecker    = (*Device)(nil)
	_ certpush.PreOrderChecker = (*Device)(nil)
)

// New returns an SSH device.
func New(cfg Config) (*Device, error) {
	if cfg.OperationTimeout < 0 {
		return nil, errors.New("ssh: operation timeout cannot be negative")
	}
	if cfg.OperationTimeout == 0 {
		cfg.OperationTimeout = defaultOperationTimeout
	}
	preset := Presets[cfg.Preset]
	if err := preset.validateOperatorTLS(cfg); err != nil {
		return nil, err
	}
	if preset.OperatorTLS && cfg.HTTPSPort == "" {
		cfg.HTTPSPort = preset.HTTPSPort
	}
	if cfg.Host == "" || cfg.User == "" {
		return nil, fmt.Errorf("ssh: host and user are required")
	}
	if cfg.CombinedPath == "" && (cfg.CertPath == "" || cfg.KeyPath == "") {
		return nil, fmt.Errorf("ssh: cert path and key path (or a combined path) are required")
	}
	if (cfg.CertPath == "") != (cfg.KeyPath == "") {
		return nil, fmt.Errorf("ssh: set both cert path and key path, or neither")
	}
	if err := validateUploadPaths("ssh", cfg.CertPath, cfg.KeyPath, cfg.CombinedPath, cfg.ChainPath); err != nil {
		return nil, err
	}
	return &Device{cfg: cfg}, nil
}

// RequiresRSAKey implements certpush.UploadKeyPolicy.
func (d *Device) RequiresRSAKey() bool { return d.cfg.RSAOnly }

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

// sshConfig is the connection part of the settings.
func (d *Device) sshConfig() sshx.Config {
	return sshx.Config{
		Host: d.cfg.Host, User: d.cfg.User, KeyFile: d.cfg.KeyFile, Password: d.cfg.Password,
		KnownHosts: d.cfg.KnownHosts, InsecureHostKey: d.cfg.InsecureHostKey,
	}
}

// CheckLogin implements certpush.LoginChecker: it logs in and out again.
func (d *Device) CheckLogin(ctx context.Context) error {
	c, err := d.dial(ctx)
	if err != nil {
		return fmt.Errorf("ssh: connect: %w", err)
	}
	_ = c.Close()
	return nil
}

type uploadDestinations struct{ cert, key, combined, chain string }

func (d *Device) destinations() uploadDestinations {
	return uploadDestinations{d.cfg.CertPath, d.cfg.KeyPath, d.cfg.CombinedPath, d.cfg.ChainPath}
}

func (p uploadDestinations) paths() []string {
	var paths []string
	for _, path := range []string{p.key, p.cert, p.combined, p.chain} {
		if path != "" {
			paths = append(paths, path)
		}
	}
	return paths
}

func (p uploadDestinations) usesDomain() bool {
	return strings.Contains(p.cert+p.key+p.combined+p.chain, "{domain}")
}

func (p uploadDestinations) withDomain(domain string) uploadDestinations {
	replace := func(path string) string { return strings.ReplaceAll(path, "{domain}", domain) }
	return uploadDestinations{replace(p.cert), replace(p.key), replace(p.combined), replace(p.chain)}
}

func (p uploadDestinations) hostname(client *ssh.Client) (string, error) {
	if !strings.Contains(p.combined, "{hostname}") {
		return "", nil
	}
	out, err := output(client, "hostname -s 2>/dev/null || hostname")
	if err != nil {
		return "", devmsg.Upload("ssh: read host name for "+p.combined, err)
	}
	if strings.TrimSpace(out) == "" {
		return "", errors.New("ssh: read host name: empty answer")
	}
	return strings.TrimSpace(out), nil
}

// CheckBeforeOrder logs in and checks recovery backups without staging
// files. For {domain}, any requested DNS name that can be used in a path
// could become the issued certificate's first DNS SAN. Install still checks
// the actual issued path and guards against backups appearing after this.
func (d *Device) CheckBeforeOrder(ctx context.Context, domains []string) error {
	client, err := d.dial(ctx)
	if err != nil {
		return fmt.Errorf("ssh: connect: %w", err)
	}
	defer client.Close()

	p := d.destinations()
	hostname, err := p.hostname(client)
	if err != nil {
		return err
	}
	usesDomain := p.usesDomain()
	if !usesDomain {
		domains = []string{""}
	}
	var paths []string
	seen := make(map[string]bool)
	for _, domain := range domains {
		candidate := p
		if usesDomain {
			if net.ParseIP(domain) != nil {
				continue // not a DNS SAN
			}
			name, err := usablePathDomain(domain)
			if err != nil {
				continue
			}
			candidate = p.withDomain(name)
		}
		candidate.combined = strings.ReplaceAll(candidate.combined, "{hostname}", hostname)
		candidatePaths := candidate.paths()
		if err := validateUploadPaths(d.Name(), candidatePaths...); err != nil {
			return err
		}
		for _, path := range candidatePaths {
			if !seen[path] {
				seen[path] = true
				paths = append(paths, path)
			}
		}
	}
	if len(paths) == 0 {
		return fmt.Errorf("%s: none of the requested DNS names can name the certificate files; set the paths explicitly", d.Name())
	}
	return readRecoveryCopies(client, paths, strings.Contains(p.combined, "{hostname}"))
}

// tmpSuffix is added to a target path for the upload before the target is
// replaced.
const tmpSuffix = ".certpush-new"

// oldSuffix is added to a target path for the copy kept until the reload
// command has worked.
const oldSuffix = ".certpush-old"

const recoveryBackupExists = 27

// checkRecoveryCopies is read-only. A dangling symlink still occupies the
// recovery path and must not be followed or removed.
func checkRecoveryCopies(targets []string) string {
	backups := recoveryPaths(targets)
	for i := range backups {
		backups[i] = shellQuote(backups[i])
	}
	return `for backup in ` + strings.Join(backups, " ") +
		`; do if [ -e "$backup" ] || [ -L "$backup" ]; then exit ` + strconv.Itoa(recoveryBackupExists) + `; fi; done`
}

const recoveryNote = "inspect the active files and recovery copies before restoring or clearing any .certpush-old files, then retry"

func readRecoveryCopies(client *ssh.Client, paths []string, hostnameDerived bool) error {
	if err := run(client, checkRecoveryCopies(paths), nil); err != nil {
		var refused *ssh.ExitError
		if errors.As(err, &refused) && refused.ExitStatus() == recoveryBackupExists {
			note := recoveryNote
			// A path expanded from the SSH hostname response must not
			// echo that remote response into diagnostics.
			if !hostnameDerived {
				note += " (" + strings.Join(recoveryPaths(paths), ", ") + ")"
			}
			return devmsg.Upload("ssh: recovery copies already present; no files changed; "+note, err)
		}
		return devmsg.Upload("ssh: could not check for recovery copies (old files left in place)", err)
	}
	return nil
}

func recoveryPaths(paths []string) []string {
	backups := make([]string, 0, len(paths))
	for _, p := range paths {
		backups = append(backups, p+oldSuffix)
	}
	return backups
}

func removeOld(files []upload) string {
	var q []string
	for _, f := range files {
		q = append(q, shellQuote(f.target+oldSuffix))
	}
	return "rm -f " + strings.Join(q, " ")
}

// upload is one file to put on the host.
type upload struct {
	what    string // for error messages
	target  string
	data    []byte
	private bool // holds the private key: created with umask 077
}

// Install writes the chain and key and runs the reload command.
//
// Every file is first uploaded next to its target as <target>.certpush-new.
// Only when all uploads have succeeded, every target is writable and a copy
// of each is kept (<target>.certpush-old) are the targets overwritten with
// "cat tmp > target", which keeps each target's owner and mode and works on
// busybox shells (OpenWrt, ESXi, QNAP). A failed upload leaves the old files
// untouched; a failed write puts the old files back from the copies, so a key
// never ends up next to a certificate it doesn't match. The copies are kept
// until the reload command has worked; a failed reload puts the old files
// back too. Whether each target existed is decided once, when the copies are
// made, so putting the files back can be run again safely: a target that
// didn't exist is removed, and one that did gets its copy back. The copies
// are removed only in a later step, after the old files are confirmed back.
// Any recovery copy from an earlier run blocks staging until it is resolved.
// This is not a cross-process lock; do not run concurrent installs for the
// same destinations.
// When the connection is lost on the way, the clean-up runs over a new,
// short connection, and the error says when it could not be confirmed.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) (installErr error) {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("ssh: a private key is required")
	}
	if Presets[d.cfg.Preset].OperatorTLS {
		if err := validateOperatorCertificate(d.Name(), cert); err != nil {
			return err
		}
	}
	if d.cfg.RSAOnly {
		leaf, err := certpush.LeafFromPEM(cert.CertPEM)
		if err != nil {
			return fmt.Errorf("%s: %w", d.Name(), err)
		}
		if _, ok := leaf.PublicKey.(*rsa.PublicKey); !ok {
			return fmt.Errorf("%s: this device takes RSA keys only; issue the certificate with an RSA key type (for example rsa2048)", d.Name())
		}
	}
	p := d.destinations()
	if p.usesDomain() {
		domain, err := pathDomain(cert)
		if err != nil {
			return fmt.Errorf("%s: %w", d.Name(), err)
		}
		p = p.withDomain(domain)
	}

	ctx, cancel := context.WithTimeout(ctx, d.cfg.OperationTimeout)
	defer cancel()
	defer func() {
		// SSH reports the connection closing, not why we closed it.
		// Preserve both the step/recovery outcome and the caller's cause.
		// A definite command refusal still decides the outcome, even
		// if the budget expired during the attempted rollback.
		var refused *ssh.ExitError
		if cause := ctx.Err(); installErr != nil && cause != nil && !errors.Is(installErr, cause) && !errors.As(installErr, &refused) {
			installErr = errors.Join(installErr, cause)
		}
	}()

	client, err := d.dial(ctx)
	if err != nil {
		return fmt.Errorf("ssh: connect: %w", err)
	}
	defer client.Close()

	hostnameDerived := strings.Contains(p.combined, "{hostname}")
	hostname, err := p.hostname(client)
	if err != nil {
		return err
	}
	p.combined = strings.ReplaceAll(p.combined, "{hostname}", hostname)
	var files []upload
	if p.key != "" {
		files = append(files,
			upload{"key", p.key, cert.KeyPEM, true},
			upload{"certificate", p.cert, cert.FullChain(), false})
	}
	if p.combined != "" {
		var both []byte
		if d.cfg.CombinedCertFirst {
			both = joinPEM(cert.FullChain(), cert.KeyPEM)
		} else {
			both = joinPEM(cert.KeyPEM, cert.FullChain())
		}
		files = append(files, upload{"combined file", p.combined, both, true})
	}
	if p.chain != "" {
		_, chain := certpush.SplitLeaf(cert.FullChain())
		if len(chain) > 0 || d.cfg.EmptyChain {
			files = append(files, upload{"chain", p.chain, chain, false})
		}
	}

	// A previous run may have installed a chain even if this run has no
	// chain to write. Its recovery copy still blocks this transaction.
	paths := p.paths()
	if err := validateUploadPaths(d.Name(), paths...); err != nil {
		return err
	}
	if err := readRecoveryCopies(client, paths, hostnameDerived); err != nil {
		return err
	}
	checkCopies := checkRecoveryCopies(paths)
	backupPaths := recoveryPaths(paths)

	// cleanup runs a clean-up command and says whether it was confirmed;
	// notConfirmed is the note for an error when it wasn't.
	cleanup := func(cmd string) bool { return d.cleanup(ctx, client, cmd) }
	// removeCopies deletes the copies of the old files once they have been
	// put back, as a step of its own, so a lost answer to the restore never
	// leaves a retry without them. It returns a note for the error when
	// that wasn't confirmed.
	removeCopies := func(files []upload) string {
		if cleanup(removeOld(files)) {
			return ""
		}
		return "; removing the copies of the old files was not confirmed, check for " + installPathNote(hostnameDerived, suffixed(files, oldSuffix), "recovery copies next to the configured destinations")
	}
	notConfirmed := func(paths []string) string {
		return "; removing the temporary files was not confirmed, check for " + installPathNote(hostnameDerived, paths, "temporary files next to the configured destinations")
	}
	for _, f := range files {
		cmd := "cat > " + shellQuote(f.target+tmpSuffix)
		if f.private {
			cmd = "umask 077 && " + cmd
		}
		if err := run(client, cmd, f.data); err != nil {
			step := "ssh: upload " + f.what + " (old files left in place)"
			if !cleanup(removeTemps(files)) {
				step += notConfirmed(suffixed(files, tmpSuffix))
			}
			return devmsg.Upload(step, err)
		}
	}
	// Check every target can be written, and keep a copy of each, before
	// replacing any: a failure halfway then puts the old files back, so a
	// key never sits next to a certificate it doesn't match. Which targets
	// existed is learned here, once, and decides how each is put back.
	out, err := runOutput(client, backupCmd(files, checkCopies))
	if err != nil {
		// The command may have stopped after creating some copies, or
		// found a recovery copy that appeared after preflight. We cannot
		// safely claim ownership of any backup here.
		note := "; recovery copies, if any, were preserved; " + recoveryNote
		if !hostnameDerived {
			note += " (" + strings.Join(backupPaths, ", ") + ")"
		}
		if !cleanup(removeTemps(files)) {
			note += notConfirmed(suffixed(files, tmpSuffix))
		}
		return devmsg.Upload("ssh: old files left in place"+note, err)
	}
	existed := existedBefore(out, len(files))
	for i, f := range files {
		tmp, target := shellQuote(f.target+tmpSuffix), shellQuote(f.target)
		cmd := "cat " + tmp + " > " + target + " && rm -f " + tmp
		if f.private {
			// A target that doesn't exist yet is created private.
			cmd = "(umask 077 && cat " + tmp + " > " + target + ") && rm -f " + tmp
		}
		if err := run(client, cmd, nil); err != nil {
			// Put back what was replaced, this file included.
			if !cleanup(removeTemps(files[i:]) + "; " + restoreCmd(files[:i+1], existed)) {
				return devmsg.Upload("ssh: write "+f.what+" ("+notPutBack(files, hostnameDerived)+")"+notConfirmed(suffixed(files[i:], tmpSuffix)), err)
			}
			return devmsg.Upload("ssh: write "+f.what+" (old files put back"+removeCopies(files)+")", err)
		}
	}
	// The copies are kept until the reload has worked: if it fails, the old
	// files go back, so the service doesn't pick up a file it refused at its
	// next restart.
	if d.cfg.ReloadCmd != "" {
		if err := run(client, d.cfg.ReloadCmd, nil); err != nil {
			if !cleanup(restoreCmd(files, existed)) {
				return devmsg.Upload("ssh: reload: "+notPutBack(files, hostnameDerived), err)
			}
			return devmsg.Upload("ssh: reload: old files put back (the service may still need a reload or restart"+removeCopies(files)+")", err)
		}
	}
	if !cleanup(removeOld(files)) {
		return fmt.Errorf("ssh: the new files are in place and the reload worked, but removing the copies of the old files was not confirmed, check for %s",
			installPathNote(hostnameDerived, suffixed(files, oldSuffix), "recovery copies next to the configured destinations"))
	}
	return nil
}

// cleanupTimeout bounds the new connection a clean-up opens when the
// install's own connection is gone.
const cleanupTimeout = 8 * time.Second

// dial opens a connection to the host.
func (d *Device) dial(ctx context.Context) (*ssh.Client, error) {
	cc, err := d.sshConfig().ClientConfig()
	if err != nil {
		return nil, err
	}
	return sshx.DialContext(ctx, d.sshAddr(), cc)
}

// cleanup runs cmd on the install's connection and, when that fails (the
// connection may be gone), once more over a new, short connection, as
// mikrotik does. It reports whether cmd was confirmed to have worked. The
// clean-up commands can be run twice.
func (d *Device) cleanup(ctx context.Context, client *ssh.Client, cmd string) bool {
	if run(client, cmd, nil) == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	c, err := d.dial(ctx)
	if err != nil {
		return false
	}
	defer c.Close()
	return run(c, cmd, nil) == nil
}

// removeTemps deletes the temporary files of files.
func removeTemps(files []upload) string {
	var q []string
	for _, f := range files {
		q = append(q, shellQuote(f.target+tmpSuffix))
	}
	return "rm -f " + strings.Join(q, " ")
}

// absentMark starts the line the backup command prints for a target that
// doesn't exist yet, followed by the file's index.
const absentMark = "certpush-absent:"

// backupCmd checks that every target can be written, then keeps a private
// copy of each target that exists (made with cat: cp -p fails on volumes
// with ACLs, seen on UniFi OS Server, and restoring only needs the content).
// A target that does not exist emits its index, not a backup. Check each
// recovery path again and use noclobber for the actual redirection so an
// existing recovery copy is never truncated.
func backupCmd(files []upload, checkCopies string) string {
	var targets, steps []string
	for i, f := range files {
		t, o := shellQuote(f.target), shellQuote(f.target+oldSuffix)
		targets = append(targets, t)
		steps = append(steps, "[ ! -e "+o+" ] && [ ! -L "+o+" ] && "+
			"if [ -e "+t+" ]; then (umask 077 && set -C && cat "+t+" > "+o+") || exit 1; "+
			"else echo "+absentMark+strconv.Itoa(i)+"; fi")
	}
	return `for f in ` + strings.Join(targets, " ") + `; do [ ! -e "$f" ] || [ -w "$f" ] || { echo "can't write $f" >&2; exit 1; }; done && ` +
		checkCopies + " && " + strings.Join(steps, " && ")
}

// existedBefore reads the backup command's output: a file existed unless
// its absentMark line is there. A line that went missing therefore keeps
// the target in place on a restore rather than removing it.
func existedBefore(out string, n int) []bool {
	existed := make([]bool, n)
	for i := range existed {
		existed[i] = true
	}
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), absentMark)
		if !ok {
			continue
		}
		if i, err := strconv.Atoi(rest); err == nil && i >= 0 && i < n {
			existed[i] = false
		}
	}
	return existed
}

// restoreCmd puts back the first len(put) files as the backup step found
// them: a target that existed gets its copy back, and one that didn't is
// removed. Every file is tried, and the command fails if any step fails or a
// copy of a file that existed is missing: the copies are only deleted after
// a confirmed restore, so a missing one means the old file can't be shown
// to be back, and the error says so. The command can be run twice, and it
// keeps the copies: removeOld deletes them in a separate step.
func restoreCmd(put []upload, existed []bool) string {
	steps := []string{"r=0"}
	for i, f := range put {
		t, o := shellQuote(f.target), shellQuote(f.target+oldSuffix)
		if !existed[i] {
			steps = append(steps, "{ rm -f "+t+" || r=1; }")
			continue
		}
		cp := "cat " + o + " > " + t
		if f.private {
			cp = "(umask 077 && " + cp + ")"
		}
		steps = append(steps, "{ if [ -e "+o+" ]; then "+cp+" || r=1; else r=1; fi; }")
	}
	return "(" + strings.Join(steps, "; ") + "; [ \"$r\" = 0 ])"
}

// notPutBack is the note for an error when putting the old files back was
// not confirmed.
func notPutBack(files []upload, hostnameDerived bool) string {
	return "putting the old files back was not confirmed: check " +
		installPathNote(hostnameDerived, paths(files), "the configured destinations") +
		"; copies of the old files may be in " +
		installPathNote(hostnameDerived, suffixed(files, oldSuffix), "the same directories")
}

// installPathNote only renders paths that were not expanded using a remote
// hostname response. Fixed descriptions still tell an operator what to inspect.
func installPathNote(hostnameDerived bool, paths []string, fallback string) string {
	if hostnameDerived {
		return fallback
	}
	return strings.Join(paths, ", ")
}

func paths(files []upload) []string {
	var out []string
	for _, f := range files {
		out = append(out, f.target)
	}
	return out
}

func suffixed(files []upload, suffix string) []string {
	var out []string
	for _, f := range files {
		out = append(out, f.target+suffix)
	}
	return out
}

// pathDomain is the certificate's first DNS name, for paths with {domain}
// (software that names its files after the site, like GitLab). Only plain
// host names are accepted, so the name can't change the directory.
func pathDomain(cert certpush.Certificate) (string, error) {
	leaf, err := certpush.LeafFromPEM(cert.CertPEM)
	if err != nil {
		return "", err
	}
	if len(leaf.DNSNames) == 0 {
		return "", fmt.Errorf("the certificate has no DNS name to put in the file path")
	}
	return usablePathDomain(leaf.DNSNames[0])
}

func usablePathDomain(domain string) (string, error) {
	name := strings.ToLower(domain)
	if strings.HasPrefix(name, "*.") {
		return "", fmt.Errorf("the certificate's first name %q is a wildcard, which can't name the file: list the host name first, or set the paths with %s and %s", name, EnvCertPath, EnvKeyPath)
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return "", fmt.Errorf("the certificate's first name %q can't be used in a file path", name)
		}
	}
	if name == "" || strings.Contains(name, "..") || strings.HasPrefix(name, ".") {
		return "", fmt.Errorf("the certificate's first name %q can't be used in a file path", name)
	}
	return name, nil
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
		return &runError{err: err, stderr: devmsg.Short(stderr.String())}
	}
	return nil
}

// runError is a command that failed, with what it wrote to stderr. Its
// SafeError leaves stderr out, for devmsg.Upload.
type runError struct {
	err    error
	stderr string
}

func (e *runError) Error() string { return e.err.Error() + ": " + e.stderr }
func (e *runError) Unwrap() error { return e.err }
func (e *runError) SafeError() string {
	var x *ssh.ExitError
	if errors.As(e.err, &x) {
		return fmt.Sprintf("exit status %d", x.ExitStatus())
	}
	return devmsg.Safe(e.err)
}

// runOutput is run with no input that also returns what cmd printed on
// standard output.
func runOutput(client *ssh.Client, cmd string) (string, error) {
	s, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	var stdout, stderr bytes.Buffer
	s.Stdout, s.Stderr = &stdout, &stderr
	if err := s.Run(cmd); err != nil {
		return "", &runError{err: err, stderr: devmsg.Short(stderr.String())}
	}
	return stdout.String(), nil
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
