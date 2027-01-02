// Package sshdev installs a certificate on any host reachable over SSH: it
// writes the certificate chain and key to the given paths and runs a reload
// command. It covers Linux servers, NAS boxes and appliances with a shell.
package sshdev

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
	// and any rollback under the same operation budget. Zero uses five minutes.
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
type Device struct {
	cfg Config
	// Only the exact built-in Webmin reload command has the private
	// configuration outcome-status protocol. A user override does not.
	managedWebminReload bool
}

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
	managedWebminReload := false
	if cfg.Preset == "webmin" {
		if cmd, err := fillPaths(webminReload, cfg); err == nil && cmd == cfg.ReloadCmd {
			managedWebminReload = true
		}
	}
	return &Device{cfg: cfg, managedWebminReload: managedWebminReload}, nil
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
	return d.sshConfig().Addr()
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

func (p uploadDestinations) usesHostname() bool {
	for _, file := range p.paths() {
		if strings.Contains(file, "{hostname}") {
			return true
		}
	}
	return false
}

func (p uploadDestinations) withHostname(hostname string) uploadDestinations {
	replace := func(path string) string { return strings.ReplaceAll(path, "{hostname}", hostname) }
	return uploadDestinations{replace(p.cert), replace(p.key), replace(p.combined), replace(p.chain)}
}

// A hostname is used as one path component, not as a shell argument or
// arbitrary remote-selected pathname. Preserve the appliance's case and
// accept simple ASCII names (including underscore), single separating dots,
// and a single optional line ending. Never return the remote answer in errors.
const maxHostnameLength = 253

var errHostnameReplyTooLong = errors.New("ssh: read host name: answer too long")

func usablePathHostname(answer string) (string, error) {
	name := answer
	if strings.HasSuffix(name, "\n") {
		name = strings.TrimSuffix(strings.TrimSuffix(name, "\n"), "\r")
	}
	if name == "" {
		return "", errors.New("ssh: read host name: empty answer")
	}
	if len(name) > maxHostnameLength || strings.HasPrefix(name, ".") ||
		strings.HasPrefix(name, "-") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return "", errors.New("ssh: read host name: invalid path component")
	}
	for _, r := range name {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_' || r == '.') {
			return "", errors.New("ssh: read host name: invalid path component")
		}
	}
	return name, nil
}

func (p uploadDestinations) hostname(client *ssh.Client) (string, error) {
	if !p.usesHostname() {
		return "", nil
	}
	out, err := hostnameOutput(client)
	if errors.Is(err, errHostnameReplyTooLong) {
		return "", errHostnameReplyTooLong
	}
	if err != nil {
		return "", prepublicationError("ssh: read host name", err, sshCause(err))
	}
	return usablePathHostname(out)
}

// CheckBeforeOrder logs in and checks the lock and recovery backups without staging
// files. For {domain}, any requested DNS name that can be used in a path
// could become the issued certificate's first DNS SAN. Install still checks
// the actual issued path and guards against backups appearing after this.
func (d *Device) CheckBeforeOrder(ctx context.Context, domains []string) error {
	client, err := d.dial(ctx)
	if err != nil {
		return fmt.Errorf("ssh: connect: %w", err)
	}
	defer client.Close()

	if err := readInstallLock(client); err != nil {
		return err
	}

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
		candidate = candidate.withHostname(hostname)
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
	return readRecoveryCopies(client, paths, p.usesHostname())
}

// tmpSuffix names the legacy staging suffix, still reserved to prevent
// paths conflicting with staging artifacts from older versions.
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
		if completedSSHCommand(err) && errors.As(err, &refused) && refused.ExitStatus() == recoveryBackupExists {
			note := recoveryNote
			// A path expanded from the SSH hostname response must not
			// echo that remote response into diagnostics.
			if !hostnameDerived {
				note += " (" + strings.Join(recoveryPaths(paths), ", ") + ")"
			}
			return prepublicationError("ssh: recovery copies already present; no files changed; "+note, err, sshCause(err))
		}
		return prepublicationError("ssh: could not check for recovery copies (old files left in place)", err, sshCause(err))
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

// The fixed lock serializes cooperating installs in the same remote /tmp
// namespace, including different SSH users and destination aliases. mkdir
// is atomic on the host, requires no flock utility, and fails closed. The
// owner creates a fresh mode-0700 subdirectory for its private staging.
const installLockDir = "/tmp/.certpush-ssh-install"
const installLocked = 28

func lockOccupied(lock string) string {
	l := shellQuote(lock)
	return "[ -e " + l + " ] || [ -L " + l + " ]"
}

func readInstallLock(client *ssh.Client) error {
	cmd := "if " + lockOccupied(installLockDir) + "; then exit " + strconv.Itoa(installLocked) + "; fi"
	if err := run(client, cmd, nil); err != nil {
		return installLockError("could not check the install lock", err)
	}
	return nil
}

func installLockError(step string, err error) error {
	var exit *ssh.ExitError
	if completedSSHCommand(err) && errors.As(err, &exit) && exit.ExitStatus() == installLocked {
		step = "another install is running or requires recovery"
	}
	return prepublicationError("ssh: "+step+"; "+lockedNote, err, sshCause(err))
}

func acquireInstallLock(lock, stage string) string {
	l, st := shellQuote(lock), shellQuote(stage)
	// Do not remove a path we didn't acquire, including a stale symlink.
	return "umask 077; if mkdir " + l + " 2>/dev/null; then mkdir " + st +
		" || { rmdir " + l + "; exit 1; }; " +
		"elif " + lockOccupied(lock) + "; then exit " + strconv.Itoa(installLocked) + "; else exit 1; fi"
}

func completedSSHCommand(err error) bool {
	var exit *ssh.ExitError
	// An exit signal may mean a descendant is still active.
	return errors.As(err, &exit) && exit.Signal() == "" && exit.ExitStatus() >= 0
}

// These statuses are emitted by webminReload only after its own
// configuration publication boundary.
const (
	webminConfigUnconfirmed       = 76
	webminConfigCleanupIncomplete = 77
)

func (d *Device) webminReloadStatus(err error) int {
	var exit *ssh.ExitError
	if d.managedWebminReload && completedSSHCommand(err) && errors.As(err, &exit) {
		return exit.ExitStatus()
	}
	return -1
}

const lockedNote = "inspect " + installLockDir + " on the SSH host; clear it only after confirming no install command or reload is still running and reconciling the active files and any .certpush-old copies"

// Install stages the new files in an operation-private SSH directory,
// retaining the host-wide lock through backup, write, reload and rollback.
// Existing recovery copies block writes and are never overwritten. If a
// command loses its reply, we retain the lock and recovery material rather
// than racing any still-running remote writes with rollback or a new run.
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
		// Preserve the caller's cause even if a later recovery command
		// failed after a completed primary refusal.
		if cause := ctx.Err(); installErr != nil && cause != nil && !errors.Is(installErr, cause) {
			installErr = withLateContext(installErr, cause)
		}
	}()

	client, err := d.dial(ctx)
	if err != nil {
		return fmt.Errorf("ssh: connect: %w", err)
	}
	defer client.Close()

	hostnameDerived := p.usesHostname()
	hostname, err := p.hostname(client)
	if err != nil {
		return err
	}
	p = p.withHostname(hostname)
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
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errors.New("ssh: could not name private staging")
	}
	lock := installLockDir
	stage := lock + "/" + hex.EncodeToString(nonce[:])
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := run(client, acquireInstallLock(lock, stage), nil); err != nil {
		return installLockError("could not acquire the install lock", err)
	}

	staged := make([]string, len(files))
	for i := range staged {
		staged[i] = shellQuote(stage + "/" + strconv.Itoa(i))
	}
	holdLock, publicationStarted, acknowledged := false, false, false
	defer func() {
		if holdLock {
			if errors.Is(installErr, certpush.ErrInstallCleanupIncomplete) {
				return // The sealed cleanup error already includes lock guidance.
			}
			installErr = sshNote{cause: installErr, note: "install lock retained; " + lockedNote}
			return
		}
		// Never release on a cancelled controller, or replay an unacknowledged
		// release: another run may then have acquired the fixed directory.
		var err error
		if stop := ctx.Err(); stop != nil {
			err = stop
		} else {
			l, st := shellQuote(lock), shellQuote(stage)
			release := "[ -d " + l + " ] && [ ! -L " + l + " ] && [ -d " + st + " ] && [ ! -L " + st + " ] && rm -f " + strings.Join(staged, " ") + " && rmdir " + st + " && rmdir " + l
			err = run(client, release, nil)
		}
		if err != nil {
			op := "ssh: releasing the install lock was not confirmed; " + lockedNote
			if acknowledged {
				installErr = devmsg.CleanupIncomplete(op, commandCause(ctx, err))
			} else {
				installErr = errors.Join(installErr, devmsg.Upload(op, commandCause(ctx, err)))
			}
		}
	}()

	if err := ctx.Err(); err != nil {
		holdLock = true
		return err
	}
	if err := readRecoveryCopies(client, paths, hostnameDerived); err != nil {
		return err
	}
	checkCopies := checkRecoveryCopies(paths)

	// Before any active target write, failures only concern staging or
	// recovery copies. No ambiguous command is followed by a cleanup write.
	prewriteFailure := func(step string, err error) error {
		if !completedSSHCommand(err) {
			holdLock = true
			step += " (remote outcome not confirmed)"
		}
		return prepublicationError(step, err, commandCause(ctx, err))
	}
	unknown := func(op string, err error) error {
		holdLock = true
		return devmsg.OutcomeUnknown(op+" (remote outcome not confirmed)", commandCause(ctx, err))
	}
	removeCopies := func() error {
		err := ctx.Err()
		if err == nil {
			err = run(client, removeOld(files), nil)
		}
		if err == nil {
			return nil
		}
		holdLock = true
		op := "ssh: removing the recovery copies was not confirmed: check " + installPathNote(hostnameDerived, suffixed(files, oldSuffix), "recovery copies next to the configured destinations")
		if acknowledged {
			return devmsg.CleanupIncomplete(op+"; install lock retained; "+lockedNote, commandCause(ctx, err))
		}
		return devmsg.Upload(op, commandCause(ctx, err))
	}
	rollback := func(put []upload, existed []bool, step string, err error) error {
		// A failure before the first exec request is definite only if no
		// previous target was changed. Do not send a rollback to an unclear
		// or cancelled connection.
		if notSent(err) && !publicationStarted {
			return prewriteFailure(step+" (old files left in place)", err)
		}
		if !completedSSHCommand(err) || ctx.Err() != nil {
			return unknown(step, err)
		}
		primary := commandCause(ctx, err)
		if e := run(client, restoreCmd(put, existed), nil); e != nil {
			holdLock = true
			return devmsg.OutcomeUnknown(step+"; "+notPutBack(files, hostnameDerived), errors.Join(primary, commandCause(ctx, e)))
		}
		note := step + " (old files put back)"
		if step == "ssh: reload" {
			note = "ssh: reload: old files put back (the service may still need a reload or restart)"
		}
		return errors.Join(sshRefusal{op: note, cause: primary}, removeCopies())
	}
	for i, f := range files {
		if err := ctx.Err(); err != nil {
			return prewriteFailure("ssh: upload "+f.what+" (old files left in place)", err)
		}
		cmd := "umask 077 && cat > " + staged[i]
		if err := run(client, cmd, f.data); err != nil {
			return prewriteFailure("ssh: upload "+f.what+" (old files left in place)", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return prewriteFailure("ssh: old files left in place", err)
	}
	out, err := runOutput(client, backupCmd(files, checkCopies))
	if err != nil {
		note := "ssh: old files left in place; recovery copies, if any, were preserved; " + recoveryNote
		if !hostnameDerived {
			note += " (" + strings.Join(suffixed(files, oldSuffix), ", ") + ")"
		}
		return prewriteFailure(note, err)
	}
	existed := existedBefore(out, len(files))
	for i, f := range files {
		step := "ssh: write " + f.what
		if err := ctx.Err(); err != nil {
			if publicationStarted {
				return unknown(step, err)
			}
			return prewriteFailure(step+" (old files left in place)", err)
		}
		target := shellQuote(f.target)
		cmd := "cat " + staged[i] + " > " + target
		if f.private {
			cmd = "(umask 077 && " + cmd + ")"
		}
		if err := run(client, cmd, nil); err != nil {
			return rollback(files[:i+1], existed, step, err)
		}
		publicationStarted = true
	}
	if d.cfg.ReloadCmd != "" {
		if err := ctx.Err(); err != nil {
			return unknown("ssh: reload", err)
		}
		if err := run(client, d.cfg.ReloadCmd, nil); err != nil {
			switch d.webminReloadStatus(err) {
			case webminConfigUnconfirmed:
				// The service configuration may still point at the new
				// files. Keep both generations and the lock; never
				// automatically restore the old TLS files or retry.
				return unknown("ssh: reload: Webmin configuration replacement or rollback not confirmed; inspect miniserv.conf and its private recovery directory", err)
			case webminConfigCleanupIncomplete:
				acknowledged, holdLock = true, true
				return devmsg.CleanupIncomplete("ssh: reload: Webmin restart confirmed, private configuration staging cleanup incomplete; install lock retained; "+lockedNote, commandCause(ctx, err))
			}
			return rollback(files, existed, "ssh: reload", err)
		}
	}
	acknowledged = true
	if err := removeCopies(); err != nil {
		return err
	}

	return nil
}

// dial opens a connection to the host.
func (d *Device) dial(ctx context.Context) (*ssh.Client, error) {
	cc, err := d.sshConfig().ClientConfig()
	if err != nil {
		return nil, err
	}
	return sshx.DialContext(ctx, d.sshAddr(), cc)
}

// absentMark starts the line the backup command prints for a target that
// doesn't exist yet, followed by the file's index.
const absentMark = "certpush-absent:"

// backupCmd checks that every target can be written, then keeps a private
// copy of each target that exists (made with cat: cp -p fails on volumes
// with ACLs, and restoring only needs the content).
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
			steps = append(steps, "{ if [ ! -e "+o+" ] && [ ! -L "+o+" ]; then rm -f "+t+" && [ ! -e "+t+" ] && [ ! -L "+t+" ] || r=1; else r=1; fi; }")
			continue
		}
		cp := "cat " + o + " > " + t
		if f.private {
			cp = "(umask 077 && " + cp + ")"
		}
		steps = append(steps, "{ if [ -f "+o+" ] && [ ! -L "+o+" ]; then "+cp+" && cmp -s "+o+" "+t+" || r=1; else r=1; fi; }")
	}
	return "(" + strings.Join(steps, "; ") + "; [ \"$r\" = 0 ])"
}

// notPutBack is the note for an error when putting the old files back was
// not confirmed.
func notPutBack(files []upload, hostnameDerived bool) string {
	return "putting the old files back was not confirmed: check " +
		installPathNote(hostnameDerived, targetPaths(files), "the configured destinations") +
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

func targetPaths(files []upload) []string {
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
		return commandNotSent{err}
	}
	defer s.Close()
	if stdin != nil {
		s.Stdin = bytes.NewReader(stdin)
	}
	// The raw remote diagnostic is not needed to classify the outcome.
	s.Stderr = io.Discard
	return s.Run(cmd)
}

// runOutput returns the backup inventory evidence from the command, never
// its raw stderr. Opening the channel before exec is a separate boundary.
func runOutput(client *ssh.Client, cmd string) (string, error) {
	s, err := client.NewSession()
	if err != nil {
		return "", commandNotSent{err}
	}
	defer s.Close()
	var stdout bytes.Buffer
	s.Stdout = &stdout
	s.Stderr = io.Discard
	if err := s.Run(cmd); err != nil {
		return "", err
	}
	return stdout.String(), nil
}

// hostnameOutput bounds the read-only command's output before accepting a
// complete successful response. It closes the channel without waiting for
// further data when the peer exceeds the maximum name plus CRLF.
func hostnameOutput(client *ssh.Client) (string, error) {
	s, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	s.Stderr = io.Discard
	stdout, err := s.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := s.Start("hostname -s 2>/dev/null || hostname"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(stdout, maxHostnameLength+3))
	if err != nil {
		return "", err
	}
	if len(b) > maxHostnameLength+2 {
		return "", errHostnameReplyTooLong
	}
	if err := s.Wait(); err != nil {
		return "", err
	}
	return string(b), nil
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
