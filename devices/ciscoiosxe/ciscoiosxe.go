// Package ciscoiosxe installs the certificate of the HTTPS server (web UI,
// WebUI of the Catalyst 9800 WLC, RESTCONF) on Cisco IOS XE devices such as
// Catalyst 9200/9300/9400/9500 switches, Catalyst 9800 wireless controllers,
// ISR 1000/4000 and Catalyst 8000 routers, over the SSH CLI.
//
// It builds a PKCS #12 file from the certificate, chain and key (with the
// legacy 3DES / SHA-1 algorithms IOS XE before 17.12.1 needs), imports it
// into a new trustpoint, points the HTTPS server at it and restarts the
// server, as Cisco documents:
//
//	crypto pki import <tp> pkcs12 terminal password <pw>   (default)
//	crypto pki import <tp> pkcs12 bootflash:<file> password <pw>   (Transfer "scp")
//	ip http secure-trustpoint <tp>
//	no ip http secure-server
//	ip http secure-server
//	write memory
//
// The trustpoint is named after the certificate (prefix, expiry date, end of
// the serial number), so a rerun with the same certificate only rebinds.
// Earlier certpush trustpoints and their key pairs are removed only after
// the new trustpoint is saved and a fresh HTTPS handshake sees its leaf,
// and only when nothing else uses them.
//
// Supported: IOS XE 16.x and 17.x. The terminal transfer is shown by Cisco
// for IOS XE 17.11; on releases where "pkcs12 terminal" is not accepted, set
// Transfer to "scp" (needs "ip scp server enable" and a privilege 15 account).
// The account needs privilege 15, or an enable password.
//
// Sources:
//   - Configure CA-signed certificates with IOS XE (17.11.1a; PKCS #12
//     terminal and URL import, and the yes/no question before keys are
//     replaced):
//     https://www.cisco.com/c/en/us/support/docs/security-vpn/public-key-infrastructure-pki/220422-configure-ca-signed-certificates-with-io.html
//   - Install web admin certificates on Catalyst 9300 (17.12.4;
//     ip http secure-trustpoint, server restart, "show ip http server secure
//     status", SHA-256 PKCS #12 not supported before 17.12.1, CSCvz41428):
//     https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/223258-install-web-admin-certificates-on.html
//   - Generate CSR for third-party certificates on Catalyst 9800 (PKCS #12
//     import from bootflash:, "-legacy -descert -macalg sha1" before 17.12.1,
//     characters to avoid in the password):
//     https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/213917-generate-csr-for-third-party-certificate.html
//   - Cisco IOS Security Command Reference, crypto key zeroize rsa / ec:
//     https://www3-realm.cisco.com/en/US/docs/ios-xml/ios/security/a1/sec-cr-c4.html
package ciscoiosxe

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/ciscocli"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/sshx"
)

// Transfer methods.
const (
	TransferTerminal = "terminal"
	TransferSCP      = "scp"
)

// Config holds the settings for one IOS XE device.
type Config struct {
	SSH sshx.Config
	// EnablePassword is sent when the account logs in to user EXEC (">").
	EnablePassword string
	// Transfer is "terminal" (paste base64, default) or "scp" (copy the
	// PKCS #12 file to FileSystem and import it from there).
	Transfer string
	// FileSystem receives the file with Transfer "scp". Default "bootflash:".
	FileSystem string
	// NamePrefix starts every trustpoint certpush creates. Default "certpush".
	NamePrefix string
	// KeepOld skips removing earlier certpush trustpoints and key pairs.
	KeepOld bool
	// HTTPSAddr is where the device serves HTTPS; default host:443.
	HTTPSAddr string
	// Timeout bounds each CLI command. Default 60s.
	Timeout time.Duration
	// probeTimeout bounds the independent HTTPS observation (default 10s).
	probeTimeout time.Duration
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_CISCOIOSXE_HOST", "CERTPUSH_CISCOIOSXE_USER", "CERTPUSH_CISCOIOSXE_KEY_FILE or CERTPUSH_CISCOIOSXE_PASSWORD",
	"CERTPUSH_CISCOIOSXE_ENABLE_PASSWORD (optional)", "CERTPUSH_CISCOIOSXE_TRANSFER (optional, terminal or scp; default terminal)",
	"CERTPUSH_CISCOIOSXE_FILESYSTEM (optional, default bootflash:)", "CERTPUSH_CISCOIOSXE_NAME_PREFIX (optional, default certpush)",
	"CERTPUSH_CISCOIOSXE_KEEP_OLD (optional)", "CERTPUSH_CISCOIOSXE_KNOWN_HOSTS (optional)", "CERTPUSH_CISCOIOSXE_INSECURE_HOST_KEY (optional)",
	"CERTPUSH_CISCOIOSXE_HTTPS_ADDR (optional)", "CERTPUSH_CISCOIOSXE_TIMEOUT (optional, default 60s)"}

// ConfigFromEnv reads the CERTPUSH_CISCOIOSXE_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("ciscoiosxe", "CISCOIOSXE")
	c := Config{
		SSH: sshx.Config{
			Host: r.Str("HOST", true), User: r.Str("USER", true),
			Password: r.Str("PASSWORD", false), KeyFile: r.Str("KEY_FILE", false),
			KnownHosts: r.Str("KNOWN_HOSTS", false), InsecureHostKey: r.Bool("INSECURE_HOST_KEY", false),
		},
		EnablePassword: r.Str("ENABLE_PASSWORD", false),
		Transfer:       r.Default("TRANSFER", TransferTerminal),
		FileSystem:     r.Default("FILESYSTEM", "bootflash:"),
		NamePrefix:     r.Default("NAME_PREFIX", "certpush"),
		KeepOld:        r.Bool("KEEP_OLD", false),
		HTTPSAddr:      r.Str("HTTPS_ADDR", false),
		Timeout:        r.Duration("TIMEOUT", 60*time.Second),
	}
	if err := r.Err(); err != nil {
		return c, err
	}
	if c.SSH.Password == "" && c.SSH.KeyFile == "" {
		return c, fmt.Errorf("ciscoiosxe: missing settings: CERTPUSH_CISCOIOSXE_KEY_FILE or CERTPUSH_CISCOIOSXE_PASSWORD")
	}
	return c, nil
}

var fsRE = regexp.MustCompile(`^[a-z0-9-]+:$`)

// Device is one IOS XE device.
type Device struct{ cfg Config }

var _ certpush.Uploader = (*Device)(nil)

// New returns an IOS XE device.
func New(cfg Config) (*Device, error) {
	if cfg.SSH.Host == "" || cfg.SSH.User == "" {
		return nil, fmt.Errorf("ciscoiosxe: host and user are required")
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	if !ciscocli.NameRE.MatchString(cfg.NamePrefix) {
		return nil, fmt.Errorf("ciscoiosxe: name prefix must start with a letter and hold only letters, digits, - and _ (32 at most)")
	}
	if cfg.Transfer == "" {
		cfg.Transfer = TransferTerminal
	}
	if cfg.Transfer != TransferTerminal && cfg.Transfer != TransferSCP {
		return nil, fmt.Errorf("ciscoiosxe: transfer must be %q or %q", TransferTerminal, TransferSCP)
	}
	if cfg.FileSystem == "" {
		cfg.FileSystem = "bootflash:"
	}
	if !fsRE.MatchString(cfg.FileSystem) {
		return nil, fmt.Errorf("ciscoiosxe: file system must look like \"bootflash:\" or \"flash:\"")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	return &Device{cfg: cfg}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "ciscoiosxe" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	return net.JoinHostPort(d.cfg.SSH.Hostname(), "443")
}

// identityRE finds the device certificate in "show crypto pki certificates
// <tp>"; the CA certificate is listed as "CA Certificate".
// Catalyst 17.12 prints the available status on the heading itself:
// https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/223258-install-web-admin-certificates-on.html
var identityRE = regexp.MustCompile(`(?m)^Certificate([ \t]+Status:[ \t]*Available)?[ \t\r]*$`)

// identitySerial returns the serial number of the device certificate in
// "show crypto pki certificates <tp>", lower case and without leading zeros.
// Cisco's Catalyst 9300 guide (document 223258) prints it as "Certificate
// Serial Number (hex):" in both the device and the CA certificate's block;
// only the device's counts.
func identitySerial(out string) (string, bool) {
	identity := false
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "CA Certificate"):
			identity = false
		case identityRE.MatchString(line):
			identity = true
		case identity:
			if v, ok := strings.CutPrefix(line, "Certificate Serial Number (hex):"); ok {
				v = strings.TrimSpace(v)
				if hexRE.MatchString(v) {
					return strings.ToLower(strings.TrimLeft(v, "0")), true
				}
			}
		}
	}
	return "", false
}

var hexRE = regexp.MustCompile(`^[[:xdigit:]]+$`)

var (
	statusRE     = regexp.MustCompile(`(?m)^HTTP secure server status:[ \t]*(\S+)[ \t\r]*$`)
	trustpointRE = regexp.MustCompile(`(?m)^HTTP secure server trustpoint:[ \t]*(\S*)[ \t\r]*$`)
	keyNameRE    = regexp.MustCompile(`(?m)^\s*Key name:\s*(\S+)`)
)

// parseHTTPSStatus requires a single recognized status. Recovery and
// post-write verification also require a single nonempty binding.
func parseHTTPSStatus(out string, requireBinding bool) (binding string, enabled, valid bool) {
	statuses := statusRE.FindAllStringSubmatch(out, -1)
	bindings := trustpointRE.FindAllStringSubmatch(out, -1)
	if len(statuses) != 1 || strings.Count(out, "HTTP secure server status:") != 1 || len(bindings) > 1 || strings.Count(out, "HTTP secure server trustpoint:") != len(bindings) {
		return "", false, false
	}
	switch strings.ToLower(statuses[0][1]) {
	case "enabled":
		enabled = true
	case "disabled":
	default:
		return "", false, false
	}
	if len(bindings) == 1 {
		binding = bindings[0][1]
	}
	if requireBinding && binding == "" {
		return "", false, false
	}
	return binding, enabled, true
}

var ownBlocks = []string{"crypto pki trustpoint", "crypto pki certificate chain"}

// Install imports the certificate, makes the HTTPS server use it, restarts
// the server, saves, then removes earlier certpush trustpoints only after
// independently observing the new leaf over HTTPS.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	b, err := ciscocli.Prepare(cert)
	if err != nil {
		return fmt.Errorf("ciscoiosxe: %w", err)
	}
	name := ciscocli.TrustpointName(d.cfg.NamePrefix, b.Leaf)
	pass, err := ciscocli.Passphrase()
	if err != nil {
		return err
	}
	der, err := b.PKCS12(pass)
	if err != nil {
		return fmt.Errorf("ciscoiosxe: build PKCS #12: %w", err)
	}
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return fmt.Errorf("ciscoiosxe: %w", err)
	}
	defer client.Close()
	cli, err := ciscocli.Open(client, d.cfg.EnablePassword, d.cfg.Timeout)
	if err != nil {
		return fmt.Errorf("ciscoiosxe: %w", err)
	}
	defer cli.Close()
	progressed := false
	run := func(op, cmd, confirm string, mutation bool) (string, error) {
		if err := ctx.Err(); err != nil {
			if progressed {
				return "", devmsg.OutcomeUnknown(op, err)
			}
			return "", err
		}
		out, err := cli.Run(cmd, confirm)
		if err != nil {
			return out, phaseFailure(ctx, op, err, mutation, progressed)
		}
		if mutation {
			progressed = true
		}
		return out, nil
	}
	if _, err := run("ciscoiosxe: disable paging", "terminal length 0", "", false); err != nil {
		return err
	}
	status, err := run("ciscoiosxe: read HTTPS status", "show ip http server secure status", "", false)
	if err != nil {
		return err
	}
	binding, enabled, valid := parseHTTPSStatus(status, false)
	if !valid {
		return errors.New("ciscoiosxe: HTTPS status not recognized")
	}
	bound := binding == name
	// Whoever turned the server off may have meant to, also when it has this
	// very certificate, so certpush never turns it on at the start of a run.
	if !enabled {
		return fmt.Errorf("ciscoiosxe: the HTTPS server is not enabled, so there is nothing to serve the certificate; turn it on with \"ip http secure-server\" if it should be on")
	}
	cfg, err := run("ciscoiosxe: read running configuration", "show running-config", "", false)
	if err != nil {
		return err
	}
	exists := contains(ciscocli.Names(cfg, "crypto pki trustpoint"), name)
	installed := false
	if exists {
		out, err := run("ciscoiosxe: read trustpoint certificate", "show crypto pki certificates "+name, "", false)
		if err != nil {
			return err
		}
		installed = identityRE.MatchString(out)
		// The name holds only the end of the serial, so another certificate
		// can have it too: never take that one for this one.
		if serial, ok := identitySerial(out); installed && ok && serial != strings.TrimLeft(b.Leaf.SerialNumber.Text(16), "0") {
			return fmt.Errorf("ciscoiosxe: trustpoint %s holds a certificate with another serial number; set another name prefix, nothing changed", name)
		}
	}
	if !installed {
		if exists {
			// A trustpoint of this name without a device certificate is left
			// from an import that failed; the import below recreates it.
			if ciscocli.Referenced(cfg, name, ownBlocks, "rsakeypair", "eckeypair") {
				return fmt.Errorf("ciscoiosxe: trustpoint %s exists without a certificate and is in use; remove it by hand", name)
			}
			if _, err := run("ciscoiosxe: enter configuration mode", "configure terminal", "", false); err != nil {
				return err
			}
			if _, err := run("ciscoiosxe: remove incomplete trustpoint", "no crypto pki trustpoint "+name, "yes", true); err != nil {
				return err
			}
			if _, err := run("ciscoiosxe: exit configuration mode", "end", "", false); err != nil {
				return err
			}
		}
		if err := d.importPKCS12(ctx, cli, name, pass, der, progressed, strings.TrimLeft(b.Leaf.SerialNumber.Text(16), "0")); err != nil {
			return err
		}
		progressed = true
	}

	// Bind and restart the HTTPS server, as Cisco documents for a new
	// trustpoint: "ip http secure-trustpoint", "no ip http secure-server",
	// "ip http secure-server". The restart drops WebUI and RESTCONF
	// sessions, so a rerun skips it, unless the server is seen serving
	// another certificate: an earlier run may have been cut off before it.
	if !installed || !bound || d.servesOther(ctx, b.Leaf) {
		if _, err := run("ciscoiosxe: enter configuration mode", "configure terminal", "", false); err != nil {
			return err
		}
		offPossible := false
		for _, step := range []struct{ op, cmd string }{
			{"ciscoiosxe: ip http secure-trustpoint", "ip http secure-trustpoint " + name},
			{"ciscoiosxe: no ip http secure-server", "no ip http secure-server"},
			{"ciscoiosxe: ip http secure-server", "ip http secure-server"},
		} {
			if err := ctx.Err(); err != nil {
				if offPossible {
					_ = cli.Close()
					return d.turnBackOn(ctx, name, devmsg.OutcomeUnknown(step.op, err))
				}
				if progressed {
					return devmsg.OutcomeUnknown(step.op, err)
				}
				return err
			}
			if step.cmd == "no ip http secure-server" {
				offPossible = true
			}
			if _, err := cli.Run(step.cmd, ""); err != nil {
				lost := phaseFailure(ctx, step.op, err, true, progressed)
				if offPossible {
					_ = cli.Close()
					return d.turnBackOn(ctx, name, lost)
				}
				return lost
			}
			progressed = true
		}
		if _, err := run("ciscoiosxe: exit configuration mode", "end", "", false); err != nil {
			return err
		}
		status, err = run("ciscoiosxe: read HTTPS status after restart", "show ip http server secure status", "", false)
		if err != nil {
			return err
		}
	}
	binding, enabled, valid = parseHTTPSStatus(status, true)
	if !valid {
		if progressed {
			return devmsg.OutcomeUnknown("ciscoiosxe: HTTPS status after change not recognized", nil)
		}
		return errors.New("ciscoiosxe: HTTPS status not recognized")
	}
	if binding != name {
		op := "ciscoiosxe: the HTTPS server does not use trustpoint requested by this run"
		if progressed {
			return devmsg.OutcomeUnknown(op, nil)
		}
		return errors.New(op)
	}
	if !enabled {
		op := "ciscoiosxe: the HTTPS server did not come back after the restart"
		if progressed {
			return devmsg.OutcomeUnknown(op, nil)
		}
		return errors.New(op)
	}
	if err := d.save(ctx, cli, progressed); err != nil {
		return err
	}
	if !d.cfg.KeepOld {
		// CLI status and a successful save establish the configuration, not
		// what HTTPS actually serves. Keep every older generation (including
		// the previous binding's keys) until a fresh handshake sees this leaf.
		// This gate is independent of the caller's optional verification.
		if d.confirmLeaf(ctx, b.Leaf) && ctx.Err() == nil {
			d.cleanup(ctx, cli, name)
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("ciscoiosxe: configuration saved, cleanup interrupted: %w", err)
		}
	}
	return nil
}

// turnBackOn turns the HTTPS server on again over a new connection, after
// this run lost its own one while the server was off. It leaves a server
// alone that has another trustpoint by now. The error says how it went: the
// configuration was not saved by this run, so the overall outcome remains
// unknown even when the requested trustpoint is observed enabled.
func (d *Device) turnBackOn(ctx context.Context, name string, lost error) error {
	// Also when ctx has ended: this run may have turned the server off.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	fail := func(detail string, err error) error {
		cause := lost
		if err != nil {
			cause = errors.Join(lost, safeCause(ctx, err))
		}
		return devmsg.OutcomeUnknown("ciscoiosxe: the HTTPS server may be off now; recovery not confirmed; "+detail+"inspect with show ip http server secure status; enable only if authorized", cause)
	}
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return fail("", err)
	}
	defer client.Close()
	cli, err := ciscocli.Open(client, d.cfg.EnablePassword, d.cfg.Timeout)
	if err != nil {
		return fail("", err)
	}
	defer cli.Close()
	run := func(cmd string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return cli.Run(cmd, "")
	}
	status, err := run("show ip http server secure status")
	if err != nil {
		return fail("", err)
	}
	binding, enabled, valid := parseHTTPSStatus(status, true)
	if !valid {
		return fail("HTTPS status not recognized; ", nil)
	}
	if binding != name {
		return fail("its trustpoint isn't the new one any more; ", nil)
	}
	if !enabled {
		// A fresh, affirmative Disabled observation and exact binding are
		// required before any recovery mutation. Never reuse the failed shell.
		for _, c := range []string{"configure terminal", "ip http secure-server", "end"} {
			if _, err := run(c); err != nil {
				return fail("", err)
			}
		}
		status, err = run("show ip http server secure status")
		if err != nil {
			return fail("", err)
		}
		binding, enabled, valid = parseHTTPSStatus(status, true)
		if !valid || binding != name || !enabled {
			return fail("HTTPS recovery status does not confirm the requested binding is enabled; ", nil)
		}
	}
	return devmsg.OutcomeUnknown("ciscoiosxe: the HTTPS server is on again with the requested trustpoint, but the configuration was not saved by this run; verify before retrying", lost)
}

// servesOther reports whether the HTTPS server answers with a certificate
// other than leaf when asked for a name of leaf's. One that can't be reached
// from here, or can't be asked that way, says nothing.
func (d *Device) servesOther(ctx context.Context, leaf *x509.Certificate) bool {
	got := d.servedLeaf(ctx, leaf)
	return got != nil && !got.Equal(leaf)
}

// servedLeaf observes the HTTPS listener using a name of the wanted leaf.
// An unavailable, stopped or unaddressable probe is not evidence of a match.
func (d *Device) servedLeaf(ctx context.Context, leaf *x509.Certificate) *x509.Certificate {
	name, _, err := net.SplitHostPort(d.Address())
	if err != nil {
		return nil
	}
	if leaf.VerifyHostname(name) != nil {
		i := slices.IndexFunc(leaf.DNSNames, func(n string) bool { return !strings.HasPrefix(n, "*") })
		if i < 0 {
			return nil
		}
		name = leaf.DNSNames[i]
	}
	probe, cancel := context.WithTimeout(ctx, d.httpsProbeTimeout())
	defer cancel()
	c, err := certpush.Served(probe, d.Address(), name)
	if err != nil || probe.Err() != nil {
		return nil
	}
	return c
}

func (d *Device) httpsProbeTimeout() time.Duration {
	if d.cfg.probeTimeout > 0 {
		return d.cfg.probeTimeout
	}
	return 10 * time.Second
}

// confirmLeaf retries fresh handshakes during the bounded restart window.
// It never treats absence of evidence as confirmation.
func (d *Device) confirmLeaf(ctx context.Context, leaf *x509.Certificate) bool {
	probe, cancel := context.WithTimeout(ctx, d.httpsProbeTimeout())
	defer cancel()
	for {
		if got := d.servedLeaf(probe, leaf); got != nil && got.Equal(leaf) && probe.Err() == nil {
			return true
		}
		select {
		case <-probe.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (d *Device) importPKCS12(ctx context.Context, cli *ciscocli.Session, name, pass string, der []byte, progressed bool, serial string) error {
	cli.Secret(pass)
	var cmd, file string
	var lines []string
	var err error
	stageWarning := func(op string) string {
		if file != "" {
			op += " (staging file may remain; check manually)"
		}
		return op
	}
	before := func(op string, err error) error {
		op = stageWarning(op)
		return phaseFailure(ctx, op, err, false, progressed)
	}
	if d.cfg.Transfer == TransferSCP {
		// IOS serves one session per connection, so copy on its own connection.
		file = d.cfg.FileSystem + name + ".p12"
		if err := ctx.Err(); err != nil {
			return before("ciscoiosxe: stage PKCS #12", err)
		}
		sc, err := sshx.Dial(ctx, d.cfg.SSH)
		if err != nil {
			return before("ciscoiosxe: open SCP connection", err)
		}
		err = sshx.SCPUpload(sc, file, der, 0o600)
		sc.Close()
		if err != nil {
			return before("ciscoiosxe: copy PKCS #12 (check ip scp server enable)", err)
		}
		cmd = "crypto pki import " + name + " pkcs12 " + file + " password " + pass
	} else {
		lines, err = pkcs12Lines(der)
		if err != nil {
			return before("ciscoiosxe: prepare PKCS #12", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return before("ciscoiosxe: enter import configuration mode", err)
	}
	if _, err := cli.Run("configure terminal", ""); err != nil {
		return before("ciscoiosxe: enter import configuration mode", err)
	}
	if err := ctx.Err(); err != nil {
		return before("ciscoiosxe: import PKCS #12", err)
	}
	op := "ciscoiosxe: import PKCS #12"
	// "yes" answers a replace-key question only for the name checked above.
	if d.cfg.Transfer == TransferSCP {
		_, err = cli.Run(cmd, "yes")
	} else {
		_, err = cli.Paste("crypto pki import "+name+" pkcs12 terminal password "+pass, lines, "yes")
	}
	if err != nil {
		if errors.Is(err, ciscocli.ErrCLI) && d.cfg.Transfer == TransferTerminal && strings.Contains(err.Error(), "Invalid input") {
			op += " (crypto pki import pkcs12 terminal password ***; this release may not take pkcs12 terminal; try transfer scp)"
		}
		// A complete explicit SCP import refusal leaves a synchronized
		// shell. Preserve the old staging cleanup only after a completed
		// mode exit, and never send cleanup after an ambiguous mutation.
		if file != "" && errors.Is(err, ciscocli.ErrCLI) && ctx.Err() == nil {
			if _, endErr := cli.Run("end", ""); endErr == nil && ctx.Err() == nil {
				if _, deleteErr := cli.Run("delete /force "+file, ""); deleteErr == nil {
					file = ""
				}
			}
		}
		return phaseFailure(ctx, stageWarning(op), err, true, progressed)
	}
	if err := ctx.Err(); err != nil {
		return devmsg.OutcomeUnknown(stageWarning(op), err)
	}
	if _, err := cli.Run("end", ""); err != nil {
		return devmsg.OutcomeUnknown(stageWarning("ciscoiosxe: exit import configuration mode"), safeCause(ctx, err))
	}
	if err := ctx.Err(); err != nil {
		return devmsg.OutcomeUnknown(stageWarning(op), err)
	}
	show, err := cli.Run("show crypto pki certificates "+name, "")
	if err != nil {
		return devmsg.OutcomeUnknown(stageWarning("ciscoiosxe: read imported trustpoint certificate"), safeCause(ctx, err))
	}
	if !identityRE.MatchString(show) {
		return devmsg.OutcomeUnknown(stageWarning("ciscoiosxe: trustpoint has no device certificate after the import"), nil)
	}
	if got, ok := identitySerial(show); ok && got != serial {
		return devmsg.OutcomeUnknown(stageWarning("ciscoiosxe: imported trustpoint holds a certificate with another serial number"), nil)
	}
	if file != "" {
		if err := ctx.Err(); err != nil {
			return devmsg.OutcomeUnknown(stageWarning(op), err)
		}
		// Only delete after the complete import and identity read. Stop if the
		// deletion loses synchronization; never send a bind on that shell.
		if _, err := cli.Run("delete /force "+file, ""); err != nil && !errors.Is(err, ciscocli.ErrCLI) {
			return devmsg.OutcomeUnknown("ciscoiosxe: remove PKCS #12 staging file (check manually)", safeCause(ctx, err))
		}
	}
	return nil
}

func pkcs12Lines(der []byte) ([]string, error) {
	return ciscocli.Base64Lines(der), nil
}

func (d *Device) save(ctx context.Context, cli *ciscocli.Session, progressed bool) error {
	if err := ctx.Err(); err != nil {
		if progressed {
			return devmsg.OutcomeUnknown("ciscoiosxe: configuration not saved", err)
		}
		return err
	}
	out, err := cli.Run("write memory", "")
	if err != nil {
		return phaseFailure(ctx, "ciscoiosxe: write memory", err, true, progressed)
	}
	if !strings.Contains(out, "[OK]") {
		return devmsg.OutcomeUnknown("ciscoiosxe: write memory did not report [OK]", nil)
	}
	return nil
}

// IOS XE can create a companion CA trustpoint with the -rrr1 suffix
// when importing a chain. A shared prefix alone does not mark ownership.
// https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/222461-configure-multi-level-ca-on-openssl-to-g.html
var managedNameRE = regexp.MustCompile(`^[0-9]{8}-[0-9A-F]{1,8}(-rrr1)?$`)

func (d *Device) managedName(name string) bool {
	suffix, ok := strings.CutPrefix(name, d.cfg.NamePrefix+"-")
	return ok && managedNameRE.MatchString(suffix)
}

// cleanup removes earlier certpush trustpoints nothing references, then the
// certpush key pairs no remaining trustpoint uses, and saves. It runs two
// passes so that CA trustpoints the import created for a multi-level chain
// (referenced by "chain-validation continue" from the old trustpoint) go
// too. Errors are ignored: the new certificate already serves and is saved.
func (d *Device) cleanup(ctx context.Context, cli *ciscocli.Session, current string) {
	run := func(cmd, confirm string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return cli.Run(cmd, confirm)
	}
	changed := false
	keyCandidates := map[string]bool{}
	for pass := 0; pass < 2; pass++ {
		cfg, err := run("show running-config", "")
		if err != nil {
			return
		}
		var removed []string
		for _, blk := range ciscocli.Blocks(cfg) {
			f := strings.Fields(blk.Head)
			if len(f) != 4 || f[0] != "crypto" || f[1] != "pki" || f[2] != "trustpoint" {
				continue
			}
			tp := f[3]
			if tp == current || !d.managedName(tp) || strings.HasPrefix(tp, current+"-") {
				continue
			}
			if ciscocli.Referenced(cfg, tp, ownBlocks, "rsakeypair", "eckeypair") {
				continue
			}
			removed = append(removed, tp)
			keyCandidates[tp] = true
			for _, l := range blk.Lines {
				lf := strings.Fields(l)
				if len(lf) >= 2 && (lf[0] == "rsakeypair" || lf[0] == "eckeypair") && d.managedName(lf[1]) {
					keyCandidates[lf[1]] = true
				}
			}
		}
		if len(removed) == 0 {
			break
		}
		if _, err := run("configure terminal", ""); err != nil {
			return
		}
		for _, tp := range removed {
			if _, err := run("no crypto pki trustpoint "+tp, "yes"); err == nil {
				changed = true
			} else if !errors.Is(err, ciscocli.ErrCLI) {
				return
			}
		}
		if _, err := run("end", ""); err != nil {
			return
		}
	}
	// Key pairs are looked at on every run, not only after a trustpoint
	// went: an earlier run may have removed one and lost its key pair's
	// removal, and a key pair in certpush's name shape that no trustpoint
	// uses is left from certpush.
	keys := map[string]string{}
	for _, typ := range []string{"rsa", "ec"} {
		if out, err := run("show crypto key mypubkey "+typ, ""); err == nil {
			for _, m := range keyNameRE.FindAllStringSubmatch(out, -1) {
				keys[m[1]] = typ
				if k := m[1]; k != current && !strings.HasPrefix(k, current+"-") && d.managedName(k) {
					keyCandidates[k] = true
				}
			}
		} else if !errors.Is(err, ciscocli.ErrCLI) {
			return
		}
	}
	var listed []string
	for k := range keyCandidates {
		// Always with a label: without one, IOS deletes every key pair.
		if _, ok := keys[k]; ok && k != "" {
			listed = append(listed, k)
		}
	}
	// Each key pair's references are read again right before its removal,
	// as the ASA provider does, so that a trustpoint made meanwhile keeps
	// its key pair; a read that fails stops the removals.
	sort.Strings(listed)
	for _, k := range listed {
		cfg, err := run("show running-config", "")
		if err != nil {
			return
		}
		if ciscocli.Referenced(cfg, k, nil) {
			continue
		}
		if _, err := run("configure terminal", ""); err != nil {
			return
		}
		if _, err := run("crypto key zeroize "+keys[k]+" "+k, "yes"); err == nil {
			changed = true
		} else if !errors.Is(err, ciscocli.ErrCLI) {
			return
		}
		if _, err := run("end", ""); err != nil {
			return
		}
	}
	if changed {
		_ = d.save(ctx, cli, true)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
