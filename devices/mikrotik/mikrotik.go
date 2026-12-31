// Package mikrotik installs a certificate on a MikroTik RouterOS 7 device
// over SSH: it copies the certificate and key with SCP, imports them under a
// new name, points the www-ssl service (and optionally api-ssl) at it, reads
// the setting back, then removes the copied files. Older certificates remain.
package mikrotik

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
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

// prefixRE keeps the name prefix safe inside RouterOS commands and the
// generated names used in RouterOS commands.
var prefixRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
var safeExistingNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Device is a RouterOS device.
type Device struct {
	cfg        Config
	unresolved atomic.Bool
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a RouterOS device.
func New(cfg Config) (*Device, error) {
	if cfg.SSH.Host == "" || cfg.SSH.User == "" {
		return nil, fmt.Errorf("mikrotik: host and user are required")
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	if !prefixRE.MatchString(cfg.NamePrefix) {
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
//
// The leaf goes in a file of its own and is imported under a unique attempt name: when
// one file holds several certificates, recent RouterOS releases give them all
// the name passed with name=, so www-ssl could pick up an intermediate. The
// intermediates are imported from a second file without a name. RouterOS
// skips a certificate it already holds, so intermediates from earlier runs
// and historical leaf certificates are retained. A leaf without an SKI
// is refused before upload if an earlier certificate may collide.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	return d.install(ctx, cert, sshx.Dial)
}

type sshDial func(context.Context, sshx.Config) (*ssh.Client, error)

const stagingCleanupTimeout = 8 * time.Second
const stagingClean = "certpush-staging-clean"

func (d *Device) install(ctx context.Context, cert certpush.Certificate, dial sshDial) (retErr error) {
	if e := ctx.Err(); e != nil {
		return e
	}
	if d.unresolved.Load() {
		return devmsg.OutcomeUnknown("mikrotik: previous install remains unresolved; inspect ownership and references before retrying", nil)
	}
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("mikrotik: a private key is required")
	}
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	fingerprints, err := chainFingerprints(chain)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(cert.CertPEM)) == 0 {
		return devmsg.Own("mikrotik: a leaf certificate is required")
	}
	leafBlock, rest := pem.Decode(leaf)
	if leafBlock == nil || leafBlock.Type != "CERTIFICATE" || len(leafBlock.Headers) != 0 || !bytes.HasPrefix(bytes.TrimSpace(leaf), []byte("-----BEGIN CERTIFICATE-----")) || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(leaf, []byte("-----BEGIN ")) != 1 {
		return devmsg.Own("mikrotik: invalid PEM leaf certificate")
	}
	parsed, e := x509.ParseCertificate(leafBlock.Bytes)
	if e != nil || parsed.IsCA {
		return devmsg.Own("mikrotik: expected a valid non-CA X.509 leaf")
	}
	if !singlePlainKey(cert.KeyPEM) {
		return devmsg.Own("mikrotik: expected exactly one unencrypted PEM private key")
	}
	if _, e := tls.X509KeyPair(leaf, cert.KeyPEM); e != nil {
		return devmsg.Own("mikrotik: a matching unencrypted PEM private key and leaf are required")
	}
	digest := sha256.Sum256(leafBlock.Bytes)
	leafFP := hex.EncodeToString(digest[:])
	if err := guardChainCollision(parsed, chain, leafFP); err != nil {
		return err
	}
	client, err := dial(ctx, d.cfg.SSH)
	if err != nil {
		return devmsg.Upload("mikrotik: connect", errors.Join(safeSSHConnect(err), ctx.Err()))
	}
	name := d.cfg.NamePrefix + "-" + httpx.Stamp(d.cfg.now()) + "-" + rand.Text()
	stage := name
	certFile, keyFile, chainFile := stage+".crt", stage+".key", stage+"-chain.crt"
	ownedName := ""
	rollbackAllowed := false
	keyConfirmed := false
	leafMayExist := false
	var files []string
	var collisionOp string
	defer func() {
		_ = client.Close()
		if retErr != nil && ctx.Err() != nil && !errors.Is(retErr, ctx.Err()) && !explicitRefusal(retErr) {
			retErr = errors.Join(retErr, ctx.Err())
		}
		if retErr != nil && leafMayExist && !keyConfirmed {
			compensated := false
			if rollbackAllowed && ownedName != "" {
				if e := d.removeOwnedKeylessLeaf(ctx, dial, ownedName, leafFP); e == nil {
					compensated = true
				} else {
					retErr = errors.Join(retErr, e)
				}
			}
			if !compensated {
				retErr = errors.Join(retErr, devmsg.OutcomeUnknown("mikrotik: exact imported leaf unresolved; inspect ownership and references before retrying", ctx.Err()))
			} else if errors.Is(retErr, certpush.ErrOutcomeUnknown) {
				// Positive initial import and exact, conditional removal
				// resolve this attempt's only possible certificate mutation.
				// Compensation is never allowed after an uncertain key
				// import or any service activation. The install still failed.
				retErr = devmsg.Upload("mikrotik: exact current-attempt keyless leaf removed; activation not attempted", errors.Join(safeSSH(retErr), ctx.Err()))
			}
		}
		if e := d.removeStaging(ctx, dial, files); e != nil {
			if retErr == nil {
				retErr = devmsg.CleanupIncomplete("mikrotik: staging cleanup not confirmed; inspect exact temporary files "+strings.Join(files, ", "), e)
			} else if errors.Is(retErr, certpush.ErrInstallCleanupIncomplete) {
				retErr = devmsg.CleanupIncomplete("mikrotik: staging cleanup incomplete; inspect exact temporary files "+strings.Join(files, ", "), errors.Join(safeSSH(retErr), safeSSH(e)))
			} else {
				retErr = errors.Join(retErr, e)
				if collisionOp != "" {
					collisionOp += "; staging cleanup not confirmed, inspect exact temporary files " + strings.Join(files, ", ")
				}
			}
		}
		// Preserve the safe, actionable collision message across any
		// joined cleanup/cancellation facts; uncertainty remains typed.
		if collisionOp != "" {
			retErr = devmsg.OutcomeUnknown(collisionOp, retErr)
		}
		if errors.Is(retErr, certpush.ErrOutcomeUnknown) {
			d.unresolved.Store(true)
		}
	}()
	if err := d.guardCollision(ctx, client, parsed, leafFP, false); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	upload := func(file string, data []byte, step string) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		files = append(files, file)
		transfer, cancel := context.WithTimeout(ctx, commandBudget)
		stop := context.AfterFunc(transfer, func() { _ = client.Close() })
		e := sshx.SCPUpload(client, file, data, 0o600)
		stop()
		defer cancel()
		if e == nil {
			return nil
		}
		var channel *ssh.OpenChannelError
		if errors.As(e, &channel) {
			return devmsg.Upload("mikrotik: "+step, safeSSH(e))
		}
		// SCP final acknowledgement can be lost after sending bytes.
		return mutationUnknown(step, transfer, e)
	}
	if e := upload(certFile, leaf, "copy certificate"); e != nil {
		return e
	}
	if e := upload(keyFile, cert.KeyPEM, "copy key"); e != nil {
		return e
	}
	if len(chain) > 0 {
		if e := upload(chainFile, chain, "copy chain"); e != nil {
			return e
		}
	}
	certCmd := fmt.Sprintf(`/certificate import file-name=%s passphrase="" name=%s`, certFile, name)
	leafMayExist = true
	out, err := d.run(ctx, client, certCmd, "import certificate", true)
	if err != nil {
		// run distinguishes pre-dispatch and complete refusal from unknown.
		// A complete non-unknown zero receipt or no output on proven
		// pre-dispatch is safe; never assume an unknown write was absent.
		certs, certKnown := importCount(out, "certificates-imported")
		keys, keyKnown := importCount(out, "private-keys-imported")
		if !errors.Is(err, certpush.ErrOutcomeUnknown) && ((certKnown && keyKnown && certs == 0 && keys == 0) || out == "" || explicitRefusal(err)) {
			leafMayExist = false
		}
		return err
	}
	hasKey := false
	n, ok := importCount(out, "certificates-imported")
	if !ok {
		return mutationUnknown("missing certificates-imported count, so it isn't confirmed", ctx, nil)
	}
	if n > 1 {
		return mutationUnknown("certificate import did not confirm exactly one leaf", ctx, nil)
	}
	if keys, known := importCount(out, "private-keys-imported"); known && keys != 0 {
		return mutationUnknown("leaf import returned contradictory private-key count", ctx, nil)
	}
	if n == 1 {
		ownedName = name
		rollbackAllowed = true
	}
	if n == 0 {
		leafMayExist = false
		found, key, e := d.existing(ctx, client, leaf)
		if e != nil {
			// A complete zero-count receipt proves no new leaf, but
			// lookup uncertainty must not authorize any later write.
			return devmsg.Upload("mikrotik: no new certificate imported and no matching certificate confirmed (certificates-imported: 0)", safeSSH(e))
		}
		name, hasKey = found, key
		if !hasKey {
			leafMayExist = true
		}
	}
	if e := d.confirmLeaf(ctx, client, name, leafFP); e != nil {
		return unknownBeforePublication(ctx, "imported certificate identity not confirmed", e)
	}
	if !hasKey {
		keyCmd := fmt.Sprintf(`/certificate import file-name=%s passphrase=""`, keyFile)
		rollbackAllowed = false
		out, err = d.run(ctx, client, keyCmd, "import private key", true)
		if ownedName != "" && !errors.Is(err, certpush.ErrOutcomeUnknown) {
			certs, certKnown := importCount(out, "certificates-imported")
			keys, keyKnown := importCount(out, "private-keys-imported")
			if certKnown && keyKnown && certs == 0 && keys == 0 || err != nil && out == "" {
				rollbackAllowed = true
			}
		}
		if err != nil {
			return err
		}
		n, ok := importCount(out, "private-keys-imported")
		if !ok {
			return mutationUnknown("missing private-keys-imported count, so it isn't confirmed", ctx, nil)
		}
		if certs, known := importCount(out, "certificates-imported"); known && certs != 0 {
			return mutationUnknown("key import returned contradictory certificate count", ctx, nil)
		}
		if n == 0 {
			return routerRefusal{message: "mikrotik: the router did not import the private key; it must match the certificate and be unencrypted (private-keys-imported: 0)"}
		}
		if n != 1 {
			return mutationUnknown("private-key import did not confirm one key", ctx, nil)
		}
	}
	if len(chain) > 0 {
		out, err := d.run(ctx, client, fmt.Sprintf(`/certificate import file-name=%s passphrase=""`, chainFile), "import certificate chain", true)
		if err != nil {
			return err
		}
		if keys, known := importCount(out, "private-keys-imported"); known && keys != 0 {
			return mutationUnknown("chain import returned contradictory private-key count", ctx, nil)
		}
		if err := d.confirmChainImport(ctx, client, out, fingerprints); err != nil {
			return unknownBeforePublication(ctx, "certificate chain import not confirmed", err)
		}
	}
	if err := d.waitForKey(ctx, client, name); err != nil {
		return unknownBeforePublication(ctx, "imported certificate key was not confirmed", err)
	}
	if e := d.confirmLeaf(ctx, client, name, leafFP); e != nil {
		return unknownBeforePublication(ctx, "imported certificate identity not confirmed before activation", e)
	}
	keyConfirmed = true
	if err := d.guardCollision(ctx, client, parsed, leafFP, true); err != nil {
		collisionOp = devmsg.Safe(err)
		if !strings.Contains(collisionOp, "activation was not attempted") {
			collisionOp += "; imported certificate retained; activation was not attempted"
		}
		return devmsg.OutcomeUnknown(collisionOp, err)
	}
	services := []string{"www-ssl"}
	if d.cfg.APISSL {
		services = append(services, "api-ssl")
	}
	activated := false
	for _, svc := range services {
		if _, err := d.run(ctx, client, fmt.Sprintf(`/ip service set %s certificate=%s`, svc, name), "set "+svc+" certificate", true); err != nil {
			if activated {
				return unknownBeforePublication(ctx, "service activation incomplete", err)
			}
			return err
		}
		activated = true
		got, e := d.run(ctx, client, fmt.Sprintf(`:put [/ip service get [find where name=%q] certificate]`, svc), "read "+svc+" certificate binding", false)
		if e != nil || strings.TrimSpace(got) != name {
			return unknownBeforePublication(ctx, svc+" still uses certificate or the binding was not confirmed", e)
		}
		if e := d.confirmLeaf(ctx, client, name, leafFP); e != nil {
			return unknownBeforePublication(ctx, svc+" bound certificate identity not confirmed", e)
		}
	}
	// Historical certificates may be used elsewhere. Keep them.
	return nil
}

func (d *Device) confirmLeaf(ctx context.Context, client *ssh.Client, name, fp string) error {
	cmd := fmt.Sprintf(`:put [:len [/certificate find where name=%q and fingerprint=%q]]`, name, fp)
	got, e := d.run(ctx, client, cmd, "confirm exact imported leaf", false)
	if e != nil {
		return e
	}
	if strings.TrimSpace(got) != "1" {
		return devmsg.Own("mikrotik: exact certificate identity not confirmed")
	}
	return nil
}

func singlePlainKey(raw []byte) bool {
	trim := bytes.TrimSpace(raw)
	block, rest := pem.Decode(trim)
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(trim, []byte("-----BEGIN ")) != 1 {
		return false
	}
	switch block.Type {
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
	default:
		return false
	}
	return bytes.HasPrefix(trim, []byte("-----BEGIN "+block.Type+"-----"))
}

const leafClean = "certpush-keyless-leaf-clean"

func ownedLeafLookup(name, fp string) string {
	return fmt.Sprintf(`:put [:len [/certificate find where name=%q and fingerprint=%q]]`, name, fp)
}
func ownedLeafCleanupCmd(name, fp string) string {
	// Only our confirmed generated name, exact DER fingerprint, and
	// absent key/unbound service. Single conditional RouterOS command.
	// No historical aliases, broad removal, or guessed identity.
	return fmt.Sprintf(`:local ids [/certificate find where name=%q and fingerprint=%q]; :if ([:len $ids] = 1) do={:foreach c in=$ids do={:if (([/certificate get $c private-key] = false) and ([:len [/ip service find where certificate=%q]] = 0)) do={/certificate remove $c; :if ([:len [/certificate find where name=%q]] = 0) do={:put %q}}}}`, name, fp, name, name, leafClean)
}
func (d *Device) removeOwnedKeylessLeaf(ctx context.Context, dial sshDial, name, fp string) error {
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), stagingCleanupTimeout)
	defer cancel()
	errUnconfirmed := devmsg.Own("mikrotik: exact keyless certificate compensation not confirmed; inspect the imported object before retrying")
	client, e := dial(c, d.cfg.SSH)
	if e != nil {
		return errUnconfirmed
	}
	defer client.Close()
	out, e := d.run(c, client, ownedLeafCleanupCmd(name, fp), "compensate exact fresh keyless leaf", true)
	if e != nil || strings.TrimSpace(out) != leafClean {
		return errUnconfirmed
	}
	return nil
}

func chainFingerprints(chain []byte) ([]string, error) {
	var fingerprints []string
	malformed := errors.New("mikrotik: certificate chain contains invalid PEM or X.509")
	for rest := bytes.TrimSpace(chain); len(rest) > 0; {
		b, tail := pem.Decode(rest)
		if b == nil || b.Type != "CERTIFICATE" || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, malformed
		}
		if bytes.Count(rest[:len(rest)-len(tail)], []byte("-----BEGIN CERTIFICATE-----")) != 1 {
			return nil, malformed
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return nil, malformed
		}
		sum := sha256.Sum256(b.Bytes)
		fingerprints = append(fingerprints, hex.EncodeToString(sum[:]))
		rest = bytes.TrimSpace(tail)
	}
	return fingerprints, nil
}

func (d *Device) confirmChainImport(ctx context.Context, client *ssh.Client, out string, fingerprints []string) error {
	// A missing counter or a small count can mean existing certificates
	// were skipped. In that case require readback of each supplied DER hash.
	n, seen := 0, false
	for _, line := range strings.Split(out, "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "certificates-imported:")
		if !ok {
			continue
		}
		count, err := strconv.Atoi(strings.TrimSpace(value))
		if seen || err != nil || count < 0 || count > len(fingerprints) {
			return mutationUnknown("ambiguous certificate chain import count", ctx, nil)
		}
		n, seen = count, true
	}
	if seen && n == len(fingerprints) {
		return nil
	}
	for i, fingerprint := range fingerprints {
		got, err := d.run(ctx, client, `:put [/certificate get `+findFingerprint(fingerprint)+` fingerprint]`, "confirm chain fingerprint", false)
		if err != nil || !strings.EqualFold(strings.TrimSpace(got), fingerprint) {
			return mutationUnknown(fmt.Sprintf("could not confirm certificate %d in the chain", i+1), ctx, err)
		}
	}
	return nil
}

func findFingerprint(fingerprint string) string {
	return fmt.Sprintf(`[find where fingerprint=%q]`, fingerprint)
}

// existing finds the certificate the router already holds with the same
// fingerprint as leaf, and says whether it has its private key. RouterOS 7
// shows a certificate's fingerprint as the SHA-256 of its DER form in hex,
// as /certificate print does; that is taken from how the router shows it,
// not from a document, so a name that can't be read back is an error.
func (d *Device) existing(ctx context.Context, client *ssh.Client, leaf []byte) (name string, hasKey bool, err error) {
	b, _ := pem.Decode(leaf)
	if b == nil {
		return "", false, fmt.Errorf("mikrotik: no certificate in the leaf")
	}
	sum := sha256.Sum256(b.Bytes)
	find := findFingerprint(hex.EncodeToString(sum[:]))
	out, err := d.run(ctx, client, `:put [/certificate get `+find+` name]`, "read matching certificate name", false)
	if err != nil {
		return "", false, err
	}
	name = strings.TrimSpace(out)
	if !safeExistingNameRE.MatchString(name) {
		return "", false, fmt.Errorf("mikrotik: no certificate with that fingerprint")
	}
	key, err := d.run(ctx, client, `:put [/certificate get `+find+` private-key]`, "read matching key status", false)
	if err != nil {
		return "", false, err
	}
	switch strings.TrimSpace(key) {
	case "true":
		return name, true, nil
	case "false":
		return name, false, nil
	default:
		return "", false, devmsg.Own("mikrotik: matching private-key status not confirmed")
	}
}

// removeStaging establishes a separate, bounded connection, because a
// cancelled or dropped install connection cannot reliably remove key files.
func (d *Device) removeStaging(ctx context.Context, dial sshDial, files []string) error {
	if len(files) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stagingCleanupTimeout)
	defer cancel()
	failed := func(cause error) error {
		// Only generated filenames and projected transport facts are
		// exposed. A cleanup write's uncertainty is secondary, not
		// an override of a previously confirmed publication/refusal.
		return errors.Join(devmsg.Own(fmt.Sprintf("mikrotik: staging cleanup not confirmed; inspect and remove these temporary files if present: %s", strings.Join(files, ", "))), safeSSH(cause), ctx.Err())
	}
	client, err := dial(ctx, d.cfg.SSH)
	if err != nil {
		return failed(err)
	}
	defer client.Close()
	out, err := d.run(ctx, client, stagingCleanupCmd(files), "remove exact staging files", true)
	if err != nil || strings.TrimSpace(out) != stagingClean {
		return failed(err)
	}
	return nil
}

func stagingCleanupCmd(files []string) string {
	conds := make([]string, 0, len(files))
	for _, file := range files {
		conds = append(conds, fmt.Sprintf("name=%q", file))
	}
	// Use RouterOS's own file IDs for exact names; verify they are gone.
	// https://manual.mikrotik.com/docs/system-information-and-utilities/files/
	find := "[/file find where " + strings.Join(conds, " or ") + "]"
	return `:foreach id in=` + find + ` do={/file remove $id}; :if ([:len ` + find +
		`] = 0) do={:put "` + stagingClean + `"}`
}

// keyWait is how long waitForKey waits for the private key.
var keyWait = 30 * time.Second

// waitForKey waits until the certificate shows its private key.
func (d *Device) waitForKey(ctx context.Context, client *ssh.Client, name string) error {
	wait, cancel := context.WithTimeout(ctx, keyWait)
	defer cancel()
	cmd := fmt.Sprintf(`:put [/certificate get [find where name=%q] private-key]`, name)
	for {
		out, e := d.run(wait, client, cmd, "read certificate private-key status", false)
		if e != nil {
			return e
		}
		switch strings.TrimSpace(out) {
		case "true":
			return nil
		case "false":
		default:
			return devmsg.Own("mikrotik: invalid private-key status")
		}
		select {
		case <-wait.Done():
			return errors.Join(devmsg.Own("mikrotik: certificate has no confirmed private key after the import"), wait.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}
