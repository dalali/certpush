// Package ciscoasa installs a certificate for the HTTPS services of a Cisco
// Secure Firewall ASA (ASDM management and AnyConnect / Secure Client SSL VPN)
// over the SSH CLI.
//
// The ASA cannot import a PEM private key from the CLI, so the provider
// builds a PKCS #12 file (with the legacy 3DES / SHA-1 algorithms older ASA
// releases need) and imports it into a new trustpoint, as Cisco documents:
//
//	crypto ca trustpoint <tp>
//	crypto ca import <tp> pkcs12 <passphrase>   (base64, ended by "quit")
//	ssl trust-point <tp> [<interface>]
//	write memory
//
// The trustpoint is named after the certificate (prefix, expiry date, end of
// the serial number), so a rerun with the same certificate finds it and only
// checks the binding. Earlier certpush trustpoints are removed only after the
// new one is bound and saved and clients get it, and only when nothing in the
// running configuration still uses them.
//
// An interface can hold more than one trustpoint, and since 9.4 the ASA shows
// an elliptic curve certificate to clients that can use one. So when the key
// type changes, certpush also takes its own earlier entry off the interface,
// or clients could go on getting the old certificate. An entry certpush didn't
// make stays if the ASA keeps it beside the new one. To keep an RSA and an ECDSA certificate side by side, give each
// its own NamePrefix.
//
// Supported: ASA 9.x software in single context mode, routed or transparent
// (ASA 5500-X, ASAv, Firepower 1000/2100/3100/4100/9300 running ASA). The
// account needs privilege 15, or an enable password. Multiple context mode is
// not supported.
//
// Sources:
//   - Install and renew certificates on ASA managed by CLI (ASAv 9.18):
//     https://www.cisco.com/c/en/us/support/docs/security/vpn-client-tools/220282-install-and-renew-certificates-on-asa-ma.html
//   - ASA command reference, crypto ca import / crypto ca trustpoint:
//     https://www3-realm.cisco.com/en/US/docs/security/asa/command-reference/c7.html
//   - ASA command reference, ssl trust-point (fallback when no interface,
//     removing a trustpoint removes its ssl trust-point entries):
//     https://www3-realm.cisco.com/en/US/docs/security/asa/command-reference/s20.html
//   - More than one trustpoint on an interface (ASA 9.20 VPN configuration
//     guide, General VPN Parameters):
//     https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-params.html
//   - The elliptic curve certificate since 9.4 (Cisco Community):
//     https://community.cisco.com/t5/network-security/anyconnect-ssl-using-wrong-certificate/m-p/2809334
//   - ASA command reference, crypto key zeroize:
//     https://www3-realm.cisco.com/en/US/docs/security/asa/command-reference/c8.html
package ciscoasa

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/ciscocli"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/sshx"
)

// Config holds the settings for one ASA.
type Config struct {
	SSH sshx.Config
	// EnablePassword is sent when the account logs in to user EXEC (">").
	EnablePassword string
	// Interfaces are the nameif names to bind with "ssl trust-point <tp>
	// <interface>". Empty binds the fallback trustpoint ("ssl trust-point
	// <tp>"), which serves every interface without its own entry.
	Interfaces []string
	// NamePrefix starts every trustpoint certpush creates. Default "certpush".
	// Earlier trustpoints with this prefix are removed, so use a prefix no
	// other trustpoint on the ASA has.
	NamePrefix string
	// KeepOld skips removing earlier certpush trustpoints and key pairs.
	KeepOld bool
	// HTTPSAddr is where the ASA serves HTTPS; default host:443.
	HTTPSAddr string
	// Timeout bounds each CLI command. Default 60s.
	Timeout time.Duration
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_CISCOASA_HOST", "CERTPUSH_CISCOASA_USER", "CERTPUSH_CISCOASA_KEY_FILE or CERTPUSH_CISCOASA_PASSWORD",
	"CERTPUSH_CISCOASA_ENABLE_PASSWORD (optional)", "CERTPUSH_CISCOASA_INTERFACES (optional, comma-separated nameif list; default: fallback trustpoint)",
	"CERTPUSH_CISCOASA_NAME_PREFIX (optional, default certpush)", "CERTPUSH_CISCOASA_KEEP_OLD (optional)",
	"CERTPUSH_CISCOASA_KNOWN_HOSTS (optional)", "CERTPUSH_CISCOASA_INSECURE_HOST_KEY (optional)",
	"CERTPUSH_CISCOASA_HTTPS_ADDR (optional)", "CERTPUSH_CISCOASA_TIMEOUT (optional, default 60s)"}

// ConfigFromEnv reads the CERTPUSH_CISCOASA_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("ciscoasa", "CISCOASA")
	c := Config{
		SSH: sshx.Config{
			Host: r.Str("HOST", true), User: r.Str("USER", true),
			Password: r.Str("PASSWORD", false), KeyFile: r.Str("KEY_FILE", false),
			KnownHosts: r.Str("KNOWN_HOSTS", false), InsecureHostKey: r.Bool("INSECURE_HOST_KEY", false),
		},
		EnablePassword: r.Str("ENABLE_PASSWORD", false),
		NamePrefix:     r.Default("NAME_PREFIX", "certpush"),
		KeepOld:        r.Bool("KEEP_OLD", false),
		HTTPSAddr:      r.Str("HTTPS_ADDR", false),
		Timeout:        r.Duration("TIMEOUT", 60*time.Second),
	}
	for _, i := range strings.Split(r.Str("INTERFACES", false), ",") {
		if i = strings.TrimSpace(i); i != "" {
			c.Interfaces = append(c.Interfaces, i)
		}
	}
	if err := r.Err(); err != nil {
		return c, err
	}
	if c.SSH.Password == "" && c.SSH.KeyFile == "" {
		return c, fmt.Errorf("ciscoasa: missing settings: CERTPUSH_CISCOASA_KEY_FILE or CERTPUSH_CISCOASA_PASSWORD")
	}
	return c, nil
}

// nameifRE keeps interface names safe inside commands.
var nameifRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Device is one ASA.
type Device struct {
	cfg    Config
	verify func(ctx context.Context, addr, serverName string, certPEM []byte) error // certpush.Verify, except in tests
}

// serveTimeout bounds the look at the web server before the clean-up.
const serveTimeout = 45 * time.Second

var _ certpush.Uploader = (*Device)(nil)

// New returns an ASA device.
func New(cfg Config) (*Device, error) {
	if cfg.SSH.Host == "" || cfg.SSH.User == "" {
		return nil, fmt.Errorf("ciscoasa: host and user are required")
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	if !ciscocli.NameRE.MatchString(cfg.NamePrefix) {
		return nil, fmt.Errorf("ciscoasa: name prefix must start with a letter and hold only letters, digits, - and _ (32 at most)")
	}
	for _, i := range cfg.Interfaces {
		if !nameifRE.MatchString(i) {
			return nil, fmt.Errorf("ciscoasa: bad interface name %q", i)
		}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	return &Device{cfg: cfg, verify: certpush.Verify}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "ciscoasa" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	return net.JoinHostPort(d.cfg.SSH.Hostname(), "443")
}

// identityRE finds the identity certificate in "show crypto ca certificates
// <tp>"; the CA certificate is listed as "CA Certificate".
var identityRE = regexp.MustCompile(`(?m)^Certificate\s*$`)

var hexSerialRE = regexp.MustCompile(`^[[:xdigit:]]+$`)

// identitySerial returns a reported full serial, not the shortened one in
// our trustpoint name. Cisco's PKCS #12 example shows a separate identity
// record and CA record; a CA's serial cannot identify the installed leaf.
// https://www.cisco.com/c/en/us/support/docs/security/vpn-client-tools/220282-install-and-renew-certificates-on-asa-ma.html
func identitySerial(out string) (string, bool) {
	inIdentity := false
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		switch line {
		case "Certificate":
			inIdentity = true
		case "CA Certificate":
			inIdentity = false
		default:
			if serial, ok := strings.CutPrefix(line, "Certificate Serial Number:"); inIdentity && ok {
				serial = strings.TrimSpace(serial)
				if hexSerialRE.MatchString(serial) {
					return strings.ToLower(strings.TrimLeft(serial, "0")), true
				}
			}
		}
	}
	return "", false
}

var ownBlocks = []string{"crypto ca trustpoint", "crypto ca certificate chain"}

// Install imports the certificate into a trustpoint, binds it with
// ssl trust-point, saves, then removes earlier certpush trustpoints.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	b, err := ciscocli.Prepare(cert)
	if err != nil {
		return fmt.Errorf("ciscoasa: %w", err)
	}
	name := ciscocli.TrustpointName(d.cfg.NamePrefix, b.Leaf)
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return fmt.Errorf("ciscoasa: %w", err)
	}
	defer client.Close()
	cli, err := ciscocli.Open(client, d.cfg.EnablePassword, d.cfg.Timeout)
	if err != nil {
		return fmt.Errorf("ciscoasa: %w", err)
	}
	defer cli.Close()
	run := func(cmd string) (string, error) {
		out, err := cli.Run(cmd, "")
		if err != nil {
			return out, fmt.Errorf("ciscoasa: %w", err)
		}
		return out, nil
	}
	if _, err := run("terminal pager 0"); err != nil {
		return err
	}
	cfg, err := run("show running-config")
	if err != nil {
		return err
	}
	if strings.Contains(cfg, "\ncontext ") || strings.HasPrefix(cfg, "context ") {
		return fmt.Errorf("ciscoasa: the ASA runs in multiple context mode, which certpush does not support")
	}
	exists := contains(ciscocli.Names(cfg, "crypto ca trustpoint"), name)
	installed := false
	if exists {
		out, err := run("show crypto ca certificates " + name)
		if err != nil {
			return err
		}
		installed = identityRE.MatchString(out)
		if serial, reported := identitySerial(out); installed && reported && serial != strings.TrimLeft(b.Leaf.SerialNumber.Text(16), "0") {
			return errors.New("ciscoasa: the existing trustpoint holds a different certificate serial; choose a distinct name prefix, nothing changed")
		}
	}
	if !installed {
		if err := d.importPKCS12(cli, b, name, exists); err != nil {
			return devmsg.Upload("ciscoasa: import PKCS #12", err)
		}
	}

	// Bind, read back, save.
	if _, err := run("configure terminal"); err != nil {
		return err
	}
	ifaces := d.cfg.Interfaces
	if len(ifaces) == 0 {
		ifaces = []string{""}
	}
	before := sslEntries(cfg)
	// attempted lists the interfaces ("" for the fallback) this run tried to
	// move to the new trustpoint, the one whose command failed included: a
	// failed answer doesn't show whether the device took the line, so a
	// refusal puts every attempted one back and reads them all back.
	var attempted []string
	for _, iface := range ifaces {
		line := binding(name, iface)
		if !contains(before[iface], line) {
			attempted = append(attempted, iface)
		}
		if _, err := run(line); err != nil {
			if len(attempted) > 0 {
				return d.undoBindings(cli, name, attempted, before, err)
			}
			_, _ = cli.Run("end", "")
			return err
		}
	}
	if _, err := run("end"); err != nil {
		return err
	}
	sslCfg, err := run("show running-config ssl")
	if err != nil {
		return err
	}
	have := sslEntries(sslCfg)
	if err := missing(have, name, ifaces); err != nil {
		return d.undoBindings(cli, name, attempted, before, err)
	}
	// Our own earlier entries, which stay when the key type changed.
	var unbind []string
	for _, iface := range ifaces {
		for _, l := range have[iface] {
			if l != binding(name, iface) && d.ours(strings.Fields(l)[2]) {
				unbind = append(unbind, l)
				if !contains(attempted, iface) {
					attempted = append(attempted, iface)
				}
			}
		}
	}
	if len(unbind) > 0 {
		if _, err := run("configure terminal"); err != nil {
			return err
		}
		for _, l := range unbind {
			if _, err := run("no " + l); err != nil {
				return d.undoBindings(cli, name, attempted, before, err)
			}
		}
		if _, err := run("end"); err != nil {
			return err
		}
		if sslCfg, err = run("show running-config ssl"); err != nil {
			return err
		}
		have = sslEntries(sslCfg)
		err := missing(have, name, ifaces)
		for _, l := range unbind {
			if f := strings.Fields(l); err == nil && contains(have[strings.Join(f[3:], " ")], l) {
				err = fmt.Errorf("ciscoasa: %q is still in the running configuration after removing it, so clients may get the old certificate", l)
			}
		}
		if err != nil {
			return d.undoBindings(cli, name, attempted, before, err)
		}
	}
	if err := d.save(cli); err != nil {
		return err
	}
	if !d.cfg.KeepOld {
		d.cleanup(ctx, cli, name, ifaces, b.Leaf)
	}
	return nil
}

// binding is the line that gives an interface, "" for the fallback, a
// trustpoint.
func binding(name, iface string) string {
	return strings.TrimSpace("ssl trust-point " + name + " " + iface)
}

// missing is the error for an interface that doesn't have the new entry.
func missing(have map[string][]string, name string, ifaces []string) error {
	for _, iface := range ifaces {
		if line := binding(name, iface); !contains(have[iface], line) {
			return fmt.Errorf("ciscoasa: %q is not in the running configuration after setting it", line)
		}
	}
	return nil
}

// ours reports whether certpush named the trustpoint, with this NamePrefix
// and not with a longer one that starts the same (see TrustpointName).
func (d *Device) ours(tp string) bool {
	rest, ok := strings.CutPrefix(tp, d.cfg.NamePrefix+"-")
	return ok && certNameRE.MatchString(rest)
}

var certNameRE = regexp.MustCompile(`^[0-9]{8}-[0-9A-F]{1,8}$`)

// sslEntries returns the plain interface and fallback bindings certpush
// changes, by interface. Domain and VPN load-balancing bindings are separate
// and are never restored in place of a plain interface binding. See Cisco ASA 9.20
// VPN Configuration Guide, "General VPN Parameters":
// https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-params.html
func sslEntries(cfg string) map[string][]string {
	out := map[string][]string{}
	for _, l := range strings.Split(cfg, "\n") {
		f := strings.Fields(l)
		if (len(f) != 3 && len(f) != 4) || f[0] != "ssl" || f[1] != "trust-point" {
			continue
		}
		iface := ""
		if len(f) > 3 {
			iface = f[3]
		}
		out[iface] = append(out[iface], strings.Join(f, " "))
	}
	return out
}

// undoBindings runs after a binding command failed, or after its result wasn't
// what it should be, with cause. attempted holds every interface ("" for the fallback) this run
// tried to change, the failed one included, since its answer doesn't show
// whether the device took the line. Each gets back the entries it had before.
// Where the new one stays beside them it is taken off, but not where an old
// one didn't come back, so that no interface ends up with nothing. All are
// read back, and the error says which are as before, which still use name and
// which can't be confirmed. Nothing is saved either way.
func (d *Device) undoBindings(cli *ciscocli.Session, name string, attempted []string, before map[string][]string, cause error) error {
	_, _ = cli.Run("end", "") // a refused command can leave the session in any mode
	_, _ = cli.Run("configure terminal", "")
	for _, i := range attempted {
		for _, old := range before[i] {
			_, _ = cli.Run(old, "")
		}
	}
	_, _ = cli.Run("end", "")
	unread := func() error {
		return fmt.Errorf("%w; the ssl trust-point entries of %s could not be read back after putting them back, so they may still use %s (not confirmed, nothing saved)",
			cause, ifaceList(attempted), name)
	}
	out, err := cli.Run("show running-config ssl", "")
	if err != nil {
		return unread()
	}
	after := sslEntries(out)
	var drop []string
	for _, i := range attempted {
		if line := binding(name, i); len(after[i]) > len(before[i]) && !contains(before[i], line) && contains(after[i], line) {
			drop = append(drop, "no "+line)
		}
	}
	if len(drop) > 0 {
		_, _ = cli.Run("configure terminal", "")
		for _, l := range drop {
			_, _ = cli.Run(l, "")
		}
		_, _ = cli.Run("end", "")
		if out, err = cli.Run("show running-config ssl", ""); err != nil {
			return unread()
		}
		after = sslEntries(out)
	}
	var still, other []string
	for _, i := range attempted {
		line := binding(name, i)
		switch {
		case same(after[i], before[i]):
		case contains(after[i], line) && !contains(before[i], line):
			still = append(still, i)
		default:
			other = append(other, i)
		}
	}
	if len(still)+len(other) == 0 {
		return fmt.Errorf("%w; read back: %s are on their previous ssl trust-point entry again (nothing saved)", cause, ifaceList(attempted))
	}
	msg := ""
	if len(still) > 0 {
		msg += fmt.Sprintf("; %s could not be put back and now use the new trustpoint %s", ifaceList(still), name)
	}
	if len(other) > 0 {
		msg += fmt.Sprintf("; %s no longer have their previous ssl trust-point entry", ifaceList(other))
	}
	return fmt.Errorf("%w%s (running configuration only, nothing saved)", cause, msg)
}

// same reports whether two interfaces' entries are the same, in any order.
func same(a, b []string) bool {
	for _, l := range a {
		if !contains(b, l) {
			return false
		}
	}
	return len(a) == len(b)
}

// ifaceList names interfaces for a message, "" being the fallback entry.
func ifaceList(ifaces []string) string {
	var names []string
	for _, i := range ifaces {
		if i == "" {
			names = append(names, "the fallback (no interface)")
		} else {
			names = append(names, i)
		}
	}
	return "interfaces " + strings.Join(names, ", ")
}

// importPKCS12 creates the trustpoint and pastes the PKCS #12 file.
func (d *Device) importPKCS12(cli *ciscocli.Session, b *ciscocli.Bundle, name string, exists bool) error {
	pass, err := ciscocli.Passphrase()
	if err != nil {
		return err
	}
	cli.Secret(pass)
	lines, err := b.PKCS12Base64(pass)
	if err != nil {
		return fmt.Errorf("ciscoasa: build PKCS #12: %w", err)
	}
	if _, err := cli.Run("configure terminal", ""); err != nil {
		return fmt.Errorf("ciscoasa: %w", err)
	}
	fail := func(err error) error {
		// Leave no empty trustpoint behind when this run created it.
		if !exists {
			_, _ = cli.Run("no crypto ca trustpoint "+name+" noconfirm", "")
		}
		_, _ = cli.Run("end", "")
		return fmt.Errorf("ciscoasa: %w", err)
	}
	if !exists {
		if _, err := cli.Run("crypto ca trustpoint "+name, ""); err != nil {
			return fail(err)
		}
		if _, err := cli.Run("exit", ""); err != nil {
			return fail(err)
		}
	}
	out, err := cli.Paste("crypto ca import "+name+" pkcs12 "+pass, lines, "")
	if err != nil {
		return fail(err)
	}
	// A good import reports success in words (Cisco document 220282); the
	// trustpoint check below confirms it.
	if !strings.Contains(out, "successfully") {
		return fail(devmsg.Said("PKCS #12 import did not report success", out))
	}
	if _, err := cli.Run("end", ""); err != nil {
		return fmt.Errorf("ciscoasa: %w", err)
	}
	out, err = cli.Run("show crypto ca certificates "+name, "")
	if err != nil {
		return fmt.Errorf("ciscoasa: %w", err)
	}
	if !identityRE.MatchString(out) {
		return devmsg.Said(fmt.Sprintf("ciscoasa: trustpoint %s has no identity certificate after the import", name), out)
	}
	return nil
}

func (d *Device) save(cli *ciscocli.Session) error {
	out, err := cli.Run("write memory", "")
	if err != nil {
		return fmt.Errorf("ciscoasa: %w", err)
	}
	if !strings.Contains(out, "[OK]") {
		return devmsg.Said("ciscoasa: write memory did not report [OK]", out)
	}
	return nil
}

func serverName(leaf *x509.Certificate, addr string) string {
	if len(leaf.DNSNames) != 0 {
		return leaf.DNSNames[0]
	}
	host, _, _ := net.SplitHostPort(addr)
	return host
}

var keyNameRE = regexp.MustCompile(`(?m)^\s*Key name:\s*(\S+)`)

// cleanup removes earlier certpush trustpoints that nothing references, then
// their key pairs once no trustpoint uses them, and saves again. It first
// looks whether clients get the new certificate: a saved binding doesn't show
// that the web server took it. If they don't yet, the old ones stay for a
// later run. That look can take a while, so the configuration is read again
// right before each removal, and nothing more is removed once it can't be
// read or the new certificate is no longer bound. Errors are ignored: the new
// certificate is bound and saved.
func (d *Device) cleanup(ctx context.Context, cli *ciscocli.Session, current string, ifaces []string, leaf *x509.Certificate) {
	cfg, err := cli.Run("show running-config", "")
	if err != nil {
		return
	}
	var old []string
	for _, tp := range ciscocli.Names(cfg, "crypto ca trustpoint") {
		if tp != current && d.ours(tp) && unused(cfg, tp) {
			old = append(old, tp)
		}
	}
	if len(old) == 0 {
		return
	}
	check, stop := context.WithTimeout(ctx, serveTimeout)
	defer stop()
	if err := d.verify(check, d.Address(), serverName(leaf, d.Address()), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})); err != nil {
		return
	}
	// remove runs one removing command if the configuration of this moment
	// allows it. It reports whether to go on with the next one.
	remove := func(cmd string, allowed func(cfg string) bool) (goOn, done bool) {
		cfg, err := cli.Run("show running-config", "")
		if err != nil || missing(sslEntries(cfg), current, ifaces) != nil {
			return false, false
		}
		if !allowed(cfg) {
			return true, false
		}
		if _, err := cli.Run("configure terminal", ""); err != nil {
			return false, false
		}
		_, refused := cli.Run(cmd, "")
		_, err = cli.Run("end", "")
		return err == nil, refused == nil
	}
	var removed []string
	for _, tp := range old {
		goOn, done := remove("no crypto ca trustpoint "+tp+" noconfirm", func(cfg string) bool { return unused(cfg, tp) })
		if done {
			removed = append(removed, tp)
		}
		if !goOn {
			break
		}
	}
	if len(removed) == 0 {
		return
	}
	keys := map[string]string{}
	for _, typ := range []string{"rsa", "ecdsa"} {
		if out, err := cli.Run("show crypto key mypubkey "+typ, ""); err == nil {
			for _, m := range keyNameRE.FindAllStringSubmatch(out, -1) {
				keys[m[1]] = typ
			}
		}
	}
	for _, tp := range removed {
		// A PKCS #12 import names the key pair after the trustpoint. Keep it
		// if another trustpoint still uses it (the same key reused on renewal).
		typ, ok := keys[tp]
		if !ok {
			continue
		}
		if goOn, _ := remove("crypto key zeroize "+typ+" label "+tp+" noconfirm", func(cfg string) bool { return !ciscocli.Referenced(cfg, tp, nil) }); !goOn {
			break
		}
	}
	_ = d.save(cli)
}

// unused reports whether nothing in the configuration refers to the
// trustpoint. "keypair <tp>" in another trustpoint names a key pair, not this
// trustpoint; anything else (ssl trust-point, webvpn, ikev2) keeps it.
func unused(cfg, tp string) bool {
	return !ciscocli.Referenced(cfg, tp, ownBlocks, "keypair")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
