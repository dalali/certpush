// Package mikrotik installs a certificate on a MikroTik RouterOS 7 device
// over SSH: it copies the certificate and key with SCP, imports them under a
// new name, points the www-ssl service (and optionally api-ssl) at it, reads
// the setting back, then removes the copied files and older certpush leaves.
package mikrotik

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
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
// regular expression that finds earlier certificates.
var prefixRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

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
// The leaf goes in a file of its own and is imported under a new name: when
// one file holds several certificates, recent RouterOS releases give them all
// the name passed with name=, so www-ssl could pick up an intermediate. The
// intermediates are imported from a second file without a name. RouterOS
// skips a certificate it already holds, so intermediates from earlier runs
// are kept and only earlier certpush leaves (the ones with a private key) are
// removed at the end, after www-ssl is read back on the new certificate.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	return d.install(ctx, cert, sshx.Dial)
}

type sshDial func(context.Context, sshx.Config) (*ssh.Client, error)

const stagingCleanupTimeout = 8 * time.Second
const stagingClean = "certpush-staging-clean"

func (d *Device) install(ctx context.Context, cert certpush.Certificate, dial sshDial) (retErr error) {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("mikrotik: a private key is required")
	}
	client, err := dial(ctx, d.cfg.SSH)
	if err != nil {
		return fmt.Errorf("mikrotik: %w", err)
	}
	name := d.cfg.NamePrefix + "-" + httpx.Stamp(d.cfg.now())
	// A nonce makes the file namespace specific to this operation even
	// if two sessions start in the same second. The imported leaf naming
	// and the policy for old imported certificates are unchanged.
	stage := name + "-" + rand.Text()
	certFile, keyFile, chainFile := stage+".crt", stage+".key", stage+"-chain.crt"
	var files []string
	defer func() {
		// Finish shutting down an interrupted upload before a new cleanup
		// session. The original context may have closed the old client.
		_ = client.Close()
		if retErr != nil && ctx.Err() != nil && !errors.Is(retErr, ctx.Err()) {
			retErr = errors.Join(retErr, ctx.Err())
		}
		if err := d.removeStaging(ctx, dial, files); err != nil {
			if retErr == nil {
				retErr = fmt.Errorf("mikrotik: certificate activation was confirmed, but temporary file removal was not: %w", err)
			} else {
				retErr = errors.Join(retErr, err)
			}
		}
	}()
	upload := func(file string, data []byte) error {
		// An upload may reach the router and then lose its final reply.
		// Register the exact destination before attempting the transfer.
		files = append(files, file)
		return sshx.SCPUpload(client, file, data, 0o600)
	}
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	fingerprints, err := chainFingerprints(chain)
	if err != nil {
		return err
	}
	if err := upload(certFile, leaf); err != nil {
		return devmsg.Upload("mikrotik: copy certificate", err)
	}
	if err := upload(keyFile, cert.KeyPEM); err != nil {
		return devmsg.Upload("mikrotik: copy key", err)
	}
	if len(chain) > 0 {
		if err := upload(chainFile, chain); err != nil {
			return devmsg.Upload("mikrotik: copy chain", err)
		}
	}

	// Certificate first, then its key, as the RouterOS manual says.
	certCmd := fmt.Sprintf(`/certificate import file-name=%s passphrase="" name=%s`, certFile, name)
	out, err := d.run(client, certCmd)
	if err != nil {
		return err
	}
	hasKey := false
	n, ok := importCount(out, "certificates-imported")
	if !ok {
		// Without the summary, certpush can't tell what was imported.
		return errors.New("mikrotik: missing certificates-imported count, so it isn't confirmed")
	}
	if n == 0 {
		// RouterOS skips a certificate it already holds: a run that
		// imported it and then failed at a later step. Go on with that one.
		found, key, err := d.existing(client, leaf)
		if err != nil {
			return fmt.Errorf("mikrotik: no new certificate imported and no matching certificate confirmed (certificates-imported: %d)", n)
		}
		name, hasKey = found, key
	}
	if !hasKey {
		keyCmd := fmt.Sprintf(`/certificate import file-name=%s passphrase=""`, keyFile)
		out, err = d.run(client, keyCmd)
		if err != nil {
			return err
		}
		n, ok := importCount(out, "private-keys-imported")
		if !ok {
			return errors.New("mikrotik: missing private-keys-imported count, so it isn't confirmed")
		}
		if n == 0 {
			return fmt.Errorf("mikrotik: the router did not import the private key; it must match the certificate and be unencrypted (private-keys-imported: %d)", n)
		}
	}
	if len(chain) > 0 {
		out, err := d.run(client, fmt.Sprintf(`/certificate import file-name=%s passphrase=""`, chainFile))
		if err != nil {
			return devmsg.Upload("mikrotik: import certificate chain", err)
		}
		if err := d.confirmChainImport(client, out, fingerprints); err != nil {
			return err
		}
	}
	// RouterOS can take a moment to attach the imported key to the
	// certificate, and www-ssl only accepts a certificate with its key.
	if err := d.waitForKey(ctx, client, name); err != nil {
		return err
	}
	services := []string{"www-ssl"}
	if d.cfg.APISSL {
		services = append(services, "api-ssl")
	}
	for _, svc := range services {
		if _, err := d.run(client, fmt.Sprintf(`/ip service set %s certificate=%s`, svc, name)); err != nil {
			return err
		}
		got, err := d.run(client, fmt.Sprintf(`:put [/ip service get [find where name=%q] certificate]`, svc))
		if err != nil {
			return err
		}
		if strings.TrimSpace(got) != name {
			return fmt.Errorf("mikrotik: %s still uses certificate %q, want %q", svc, strings.TrimSpace(got), name)
		}
	}
	// Tidy up earlier certpush leaves that no service uses any more.
	// Intermediates are left alone: a new import skips ones already present.
	_, _ = sshx.Run(client, cleanupCmd(d.cfg.NamePrefix, name), nil)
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

func (d *Device) confirmChainImport(client *ssh.Client, out string, fingerprints []string) error {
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
			return errors.New("mikrotik: ambiguous certificate chain import count")
		}
		n, seen = count, true
	}
	if seen && n == len(fingerprints) {
		return nil
	}
	for i, fingerprint := range fingerprints {
		got, err := d.run(client, `:put [/certificate get `+findFingerprint(fingerprint)+` fingerprint]`)
		if err != nil || !strings.EqualFold(strings.TrimSpace(got), fingerprint) {
			return devmsg.Upload(fmt.Sprintf("mikrotik: could not confirm certificate %d in the chain", i+1), devmsg.Wrap("fingerprint readback failed", err))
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
func (d *Device) existing(client *ssh.Client, leaf []byte) (name string, hasKey bool, err error) {
	b, _ := pem.Decode(leaf)
	if b == nil {
		return "", false, fmt.Errorf("mikrotik: no certificate in the leaf")
	}
	sum := sha256.Sum256(b.Bytes)
	find := findFingerprint(hex.EncodeToString(sum[:]))
	out, err := d.run(client, `:put [/certificate get `+find+` name]`)
	if err != nil {
		return "", false, err
	}
	name = strings.TrimSpace(out)
	if name == "" || strings.ContainsAny(name, " \t\r\n\"$[]{};") {
		return "", false, fmt.Errorf("mikrotik: no certificate with that fingerprint")
	}
	key, err := d.run(client, `:put [/certificate get `+find+` private-key]`)
	if err != nil {
		return "", false, err
	}
	return name, strings.TrimSpace(key) == "true", nil
}

// removeStaging establishes a separate, bounded connection, because a
// cancelled or dropped install connection cannot reliably remove key files.
func (d *Device) removeStaging(ctx context.Context, dial sshDial, files []string) error {
	if len(files) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stagingCleanupTimeout)
	defer cancel()
	failed := func() error {
		// Report only the filenames we generated, never the router's reply.
		return fmt.Errorf("mikrotik: staging cleanup not confirmed; inspect and remove these temporary files if present: %s", strings.Join(files, ", "))
	}
	client, err := dial(ctx, d.cfg.SSH)
	if err != nil {
		return failed()
	}
	defer client.Close()
	out, err := d.run(client, stagingCleanupCmd(files))
	if err != nil || strings.TrimSpace(out) != stagingClean {
		return failed()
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
	cmd := fmt.Sprintf(`:put [/certificate get [find where name=%q] private-key]`, name)
	deadline := time.Now().Add(keyWait)
	for {
		out, err := d.run(client, cmd)
		if err != nil {
			return err
		}
		if strings.TrimSpace(out) == "true" {
			return nil
		}
		if time.Now().After(deadline) {
			detail, _ := sshx.Run(client, fmt.Sprintf(`/certificate print detail where name=%q`, name), nil)
			return fmt.Errorf("mikrotik: certificate %s has no private key after the import: %s", name, strings.TrimSpace(detail))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// cleanupCmd removes earlier leaves this provider imported: only names made
// of the prefix and a timestamp in the format of httpx.Stamp (so neither a
// certificate the user named "<prefix>-something" nor one made with a longer
// prefix such as "<prefix>-lab" matches), with a private key, other than
// current, and not used by any /ip service.
func cleanupCmd(prefix, current string) string {
	digits := func(n int) string { return strings.Repeat("[0-9]", n) }
	// The prefix holds only letters, digits, - and _ (see New). Inside a
	// RouterOS string "$" starts a variable, so the end anchor is written \$.
	pattern := "^" + prefix + "-" + digits(8) + "-" + digits(6) + `\$`
	return fmt.Sprintf(`:foreach c in=[/certificate find where name~"%s" and name!=%q and private-key] do={`+
		`:local n [/certificate get $c name]; `+
		`:if ([:len [/ip service find where certificate=$n]] = 0) do={/certificate remove $c}}`, pattern, current)
}

// run runs one RouterOS command and turns an error printed on the console
// into an error: RouterOS does not always set an exit status for them.
func (d *Device) run(client *ssh.Client, cmd string) (string, error) {
	out, err := sshx.Run(client, cmd, nil)
	if err != nil {
		return out, fmt.Errorf("mikrotik: %w", err)
	}
	// Report known failure counts without including console text.
	for _, f := range []string{"decryption-failures", "keys-with-no-certificate"} {
		if n, ok := importCount(out, f); ok && n > 0 {
			return out, fmt.Errorf("mikrotik: certificate import failed (%s: %d)", f, n)
		}
	}
	lower := strings.ToLower(out)
	for _, m := range consoleErrors {
		if strings.Contains(lower, m) {
			return out, devmsg.Said(fmt.Sprintf("mikrotik: %q", cmd), out)
		}
	}
	return out, nil
}

// consoleErrors are the messages the RouterOS console prints on failure.
var consoleErrors = []string{"failure:", "bad command name", "expected end of command", "syntax error",
	"input does not match any value", "no such item", "invalid value"}

var countRE = regexp.MustCompile(`([a-z-]+):\s*(\d+)`)

// importCount reads one counter from the summary /certificate import prints,
// for example "certificates-imported: 1".
func importCount(out, field string) (int, bool) {
	for _, m := range countRE.FindAllStringSubmatch(out, -1) {
		if m[1] == field {
			n, err := strconv.Atoi(m[2])
			return n, err == nil
		}
	}
	return 0, false
}
