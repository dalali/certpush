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

// The shared driver records the last complete prompt. A known prompt
// shape alone does not establish a requested mode transition.
var errUnexpectedMode = errors.New("ciscoasa: CLI mode transition not confirmed")

func asaMode(cli *ciscocli.Session, mode string) bool {
	if mode == "exec" {
		return strings.HasSuffix(cli.Prompt, "#") && !strings.Contains(cli.Prompt, "(")
	}
	return strings.HasSuffix(cli.Prompt, "("+mode+")#")
}

func modeAfter(cmd string, mutation bool) string {
	switch cmd {
	case "configure terminal":
		return "config"
	case "end", "show running-config", "show running-config ssl", "terminal pager 0":
		return "exec"
	}
	if strings.HasPrefix(cmd, "show crypto ca certificates ") {
		return "exec"
	}
	if mutation {
		return "config"
	}
	return ""
}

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
	if !asaMode(cli, "exec") {
		return errUnexpectedMode
	}
	progressed := false
	run := func(op, cmd string, mutation bool) (string, error) {
		if err := ctx.Err(); err != nil {
			if progressed {
				return "", devmsg.OutcomeUnknown(op, err)
			}
			return "", err
		}
		out, err := cli.Run(cmd, "")
		if err != nil {
			if !mutation && progressed {
				return out, devmsg.OutcomeUnknown(op, safeCause(ctx, err))
			}
			if mutation && errors.Is(err, ciscocli.ErrCLI) && !asaMode(cli, "config") {
				return out, devmsg.OutcomeUnknown(op, safeCause(ctx, err))
			}
			return out, phaseFailure(ctx, op, err, mutation)
		}
		if mode := modeAfter(cmd, mutation); mode != "" && !asaMode(cli, mode) {
			if mutation || progressed {
				return out, devmsg.OutcomeUnknown(op, errUnexpectedMode)
			}
			return out, errUnexpectedMode
		}
		if mutation {
			progressed = true
		}
		return out, nil
	}
	if _, err := run("ciscoasa: set terminal pager", "terminal pager 0", false); err != nil {
		return err
	}
	cfg, err := run("ciscoasa: read running configuration", "show running-config", false)
	if err != nil {
		return err
	}
	if strings.Contains(cfg, "\ncontext ") || strings.HasPrefix(cfg, "context ") {
		return fmt.Errorf("ciscoasa: the ASA runs in multiple context mode, which certpush does not support")
	}
	before, valid := sslEntriesChecked(cfg)
	if !valid || !recognizedFullConfig(cfg) {
		return errors.New("ciscoasa: running ssl trust-point configuration not recognized")
	}
	exists := contains(ciscocli.Names(cfg, "crypto ca trustpoint"), name)
	installed := false
	if exists {
		out, err := run("ciscoasa: read trustpoint certificate", "show crypto ca certificates "+name, false)
		if err != nil {
			return err
		}
		installed = identityRE.MatchString(out)
		if !installed {
			// An opaque or CA-only response is not affirmative evidence
			// that this existing trustpoint can be safely imported into.
			if strings.TrimSpace(withoutCommandEcho(out, "show crypto ca certificates "+name)) != "" || contains(ciscocli.Names(cfg, "crypto ca certificate chain"), name) || !unused(cfg, name) {
				return errors.New("ciscoasa: existing trustpoint is not confirmed empty and unused, nothing changed")
			}
		}
		if serial, reported := identitySerial(out); installed && reported && serial != strings.TrimLeft(b.Leaf.SerialNumber.Text(16), "0") {
			return errors.New("ciscoasa: the existing trustpoint holds a different certificate serial; choose a distinct name prefix, nothing changed")
		}
	}
	if !installed {
		if err := d.importPKCS12(ctx, cli, b, name, exists); err != nil {
			return err
		}
		progressed = true
	}

	// Bind, read back, save. The failed attempted interface is included only
	// when the command was dispatched. An unconfirmed reply is not safe to
	// roll back: the session may no longer be synchronized.
	if _, err := run("ciscoasa: enter configuration mode", "configure terminal", false); err != nil {
		return err
	}
	ifaces := d.cfg.Interfaces
	if len(ifaces) == 0 {
		ifaces = []string{""}
	}
	var attempted []string
	bindingFailure := func(err error) error {
		if errors.Is(err, certpush.ErrOutcomeUnknown) {
			return err
		}
		if ctx.Err() != nil && len(attempted) > 0 {
			return devmsg.OutcomeUnknown("ciscoasa: ssl trust-point change not confirmed", errors.Join(err, ctx.Err()))
		}
		var refused interface{ DeviceRefused() }
		if len(attempted) > 0 && errors.As(err, &refused) {
			return d.undoBindings(ctx, cli, name, attempted, before, err)
		}
		return err
	}
	for _, iface := range ifaces {
		if err := ctx.Err(); err != nil {
			if progressed {
				return devmsg.OutcomeUnknown("ciscoasa: ssl trust-point change incomplete", err)
			}
			return err
		}
		line := binding(name, iface)
		if !contains(before[iface], line) {
			attempted = append(attempted, iface)
		}
		if _, err := run("ciscoasa: set ssl trust-point", line, true); err != nil {
			return bindingFailure(err)
		}
	}
	if _, err := run("ciscoasa: exit configuration mode", "end", false); err != nil {
		return err
	}
	readSSL := func() (map[string][]string, error) {
		sslCfg, err := run("ciscoasa: read ssl trust-point configuration", "show running-config ssl", false)
		if err != nil {
			return nil, err
		}
		have, valid := sslReadback(sslCfg)
		if !valid {
			return nil, devmsg.OutcomeUnknown("ciscoasa: ssl trust-point readback not recognized", nil)
		}
		return have, nil
	}
	have, err := readSSL()
	if err != nil {
		return err
	}
	if err := missing(have, name, ifaces); err != nil {
		return d.undoBindings(ctx, cli, name, attempted, before, err)
	}
	// Our own earlier entries, which stay when the key type changed.
	var unbind []struct{ line, iface string }
	for _, iface := range ifaces {
		for _, l := range have[iface] {
			if l != binding(name, iface) && d.ours(strings.Fields(l)[2]) {
				unbind = append(unbind, struct{ line, iface string }{l, iface})
			}
		}
	}
	if len(unbind) > 0 {
		if _, err := run("ciscoasa: enter configuration mode", "configure terminal", false); err != nil {
			return err
		}
		for _, u := range unbind {
			if err := ctx.Err(); err != nil {
				return devmsg.OutcomeUnknown("ciscoasa: ssl trust-point change incomplete", err)
			}
			if !contains(attempted, u.iface) {
				attempted = append(attempted, u.iface)
			}
			if _, err := run("ciscoasa: remove previous ssl trust-point", "no "+u.line, true); err != nil {
				return bindingFailure(err)
			}
		}
		if _, err := run("ciscoasa: exit configuration mode", "end", false); err != nil {
			return err
		}
		have, err = readSSL()
		if err != nil {
			return err
		}
		err := missing(have, name, ifaces)
		for _, u := range unbind {
			if err == nil && contains(have[u.iface], u.line) {
				err = fmt.Errorf("ciscoasa: %q is still in the running configuration after removing it, so clients may get the old certificate", u.line)
			}
		}
		if err != nil {
			return d.undoBindings(ctx, cli, name, attempted, before, err)
		}
	}
	if err := d.save(ctx, cli, progressed); err != nil {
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

// sslEntriesChecked rejects malformed trust-point lines instead of treating
// them as absence. Separate documented domain and VPN load-balancing
// bindings remain outside the plain-interface map.
func sslEntriesChecked(cfg string) (map[string][]string, bool) {
	for _, l := range strings.Split(cfg, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "ssl" || f[1] != "trust-point" {
			continue
		}
		// Cisco ASA command reference: ssl trust-point name [interface
		// [vpnlb-ip] | domain domain-name]. Only complete separate
		// bindings may be ignored by the plain-interface map.
		switch len(f) {
		case 3:
		case 4:
			if f[3] == "domain" || f[3] == "vpnlb-ip" {
				return nil, false
			}
		case 5:
			if f[3] == "domain" && f[4] != "vpnlb-ip" && f[4] != "domain" {
				continue
			}
			if f[3] != "domain" && f[3] != "vpnlb-ip" && f[4] == "vpnlb-ip" {
				continue
			}
			return nil, false
		default:
			return nil, false
		}
	}
	return sslEntries(cfg), true
}

// The scoped show command should contain only SSL configuration or its
// ordinary comment/header lines. An opaque nonempty reply is not proof
// that no bindings exist.
func sslReadback(cfg string) (map[string][]string, bool) {
	cfg = withoutCommandEcho(cfg, "show running-config ssl")
	for _, l := range strings.Split(cfg, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "ssl ") && !strings.HasPrefix(l, "!") && !strings.HasPrefix(l, ":") {
			return nil, false
		}
	}
	return sslEntriesChecked(cfg)
}

// The terminal can leave a space before its echoed command; strip only an
// exact first-line echo, not arbitrary returned text.
func withoutCommandEcho(out, cmd string) string {
	first, rest, _ := strings.Cut(out, "\n")
	if strings.TrimSpace(first) == cmd {
		return rest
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
func (d *Device) undoBindings(ctx context.Context, cli *ciscocli.Session, name string, attempted []string, before map[string][]string, cause error) error {
	if len(attempted) == 0 {
		return cause
	}
	var secondary error
	unread := func(err error) error {
		return devmsg.OutcomeUnknown("ciscoasa: ssl trust-point rollback not confirmed, nothing saved", errors.Join(cause, secondary, safeCause(ctx, err)))
	}
	step := func(cmd string, allowRefusal bool) error {
		if err := ctx.Err(); err != nil {
			return unread(err)
		}
		_, err := cli.Run(cmd, "")
		mode := modeAfter(cmd, allowRefusal)
		if err == nil {
			if mode != "" && !asaMode(cli, mode) {
				return unread(errUnexpectedMode)
			}
			return nil
		}
		if allowRefusal && errors.Is(err, ciscocli.ErrCLI) && ctx.Err() == nil && asaMode(cli, "config") {
			secondary = errors.Join(secondary, safeCause(ctx, err))
			return nil
		}
		return unread(err)
	}
	if strings.Contains(cli.Prompt, "(") {
		if err := step("end", false); err != nil {
			return err
		}
	}
	if err := step("configure terminal", false); err != nil {
		return err
	}
	for _, i := range attempted {
		for _, old := range before[i] {
			if err := step(old, true); err != nil {
				return err
			}
		}
	}
	if err := step("end", false); err != nil {
		return err
	}
	read := func() (map[string][]string, error) {
		if err := ctx.Err(); err != nil {
			return nil, unread(err)
		}
		out, err := cli.Run("show running-config ssl", "")
		if err != nil {
			return nil, unread(err)
		}
		after, valid := sslReadback(out)
		if !valid {
			return nil, unread(errors.New("ssl trust-point readback not recognized"))
		}
		return after, nil
	}
	after, err := read()
	if err != nil {
		return err
	}
	var drop []string
	for _, i := range attempted {
		line := binding(name, i)
		allRestored := containsAll(after[i], before[i])
		if allRestored && !contains(before[i], line) && contains(after[i], line) {
			drop = append(drop, "no "+line)
		}
	}
	if len(drop) > 0 {
		if err := step("configure terminal", false); err != nil {
			return err
		}
		for _, l := range drop {
			if err := step(l, true); err != nil {
				return err
			}
		}
		if err := step("end", false); err != nil {
			return err
		}
		after, err = read()
		if err != nil {
			return err
		}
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
		return fmt.Errorf("%w; read back: %s are on their previous ssl trust-point entry again (nothing saved)", errors.Join(cause, secondary), ifaceList(attempted))
	}
	msg := ""
	if len(still) > 0 {
		msg += fmt.Sprintf("; %s could not be put back and now use the new trustpoint %s", ifaceList(still), name)
	}
	if len(other) > 0 {
		msg += fmt.Sprintf("; %s no longer have their previous ssl trust-point entry", ifaceList(other))
	}
	return devmsg.OutcomeUnknown("ciscoasa: ssl trust-point rollback incomplete"+msg+" (running configuration only, nothing saved)", errors.Join(safeCause(ctx, cause), secondary))
}

// containsAll checks the whole previous entry multiset, not a count or
// the presence of just one entry. Duplicate output cannot hide a missing
// prior binding.
func containsAll(have, want []string) bool {
	counts := map[string]int{}
	for _, l := range have {
		counts[l]++
	}
	for _, l := range want {
		if counts[l] == 0 {
			return false
		}
		counts[l]--
	}
	return true
}

// same reports whether two interfaces' entries are the same, in any order.
func same(a, b []string) bool { return len(a) == len(b) && containsAll(a, b) }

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
func (d *Device) importPKCS12(ctx context.Context, cli *ciscocli.Session, b *ciscocli.Bundle, name string, exists bool) error {
	pass, err := ciscocli.Passphrase()
	if err != nil {
		return err
	}
	cli.Secret(pass)
	lines, err := b.PKCS12Base64(pass)
	if err != nil {
		return fmt.Errorf("ciscoasa: build PKCS #12: %w", err)
	}
	created := false
	before := func(op string, err error) error {
		if created {
			return devmsg.OutcomeUnknown(op, safeCause(ctx, err))
		}
		return phaseFailure(ctx, op, err, false)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err = cli.Run("configure terminal", ""); err != nil {
		return before("ciscoasa: enter import configuration mode", err)
	}
	if !asaMode(cli, "config") {
		return errUnexpectedMode
	}
	if !exists {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err = cli.Run("crypto ca trustpoint "+name, ""); err != nil {
			if errors.Is(err, ciscocli.ErrCLI) && !asaMode(cli, "config") {
				return devmsg.OutcomeUnknown("ciscoasa: create trustpoint", safeCause(ctx, err))
			}
			return phaseFailure(ctx, "ciscoasa: create trustpoint", err, true)
		}
		if !asaMode(cli, "config-ca-trustpoint") {
			return devmsg.OutcomeUnknown("ciscoasa: create trustpoint", errUnexpectedMode)
		}
		created = true
		if err := ctx.Err(); err != nil {
			return before("ciscoasa: leave trustpoint configuration mode", err)
		}
		if _, err = cli.Run("exit", ""); err != nil {
			return before("ciscoasa: leave trustpoint configuration mode", err)
		}
		if !asaMode(cli, "config") {
			return before("ciscoasa: leave trustpoint configuration mode", errUnexpectedMode)
		}
	}
	const op = "ciscoasa: import PKCS #12"
	if err := ctx.Err(); err != nil {
		return before(op, err)
	}
	out, err := cli.Paste("crypto ca import "+name+" pkcs12 "+pass, lines, "")
	if err != nil {
		cause := phaseFailure(ctx, op, err, true)
		if errors.Is(err, ciscocli.ErrCLI) {
			if !asaMode(cli, "config") && !asaMode(cli, "exec") {
				return devmsg.OutcomeUnknown(op, safeCause(ctx, err))
			}
			if stop := ctx.Err(); stop != nil {
				return devmsg.OutcomeUnknown("ciscoasa: import PKCS #12: refusal; trustpoint state not confirmed", errors.Join(cause, stop))
			}
			if created {
				return d.cleanRefusedImport(ctx, cli, name, cause)
			}
			// A pre-existing trustpoint is never a cleanup candidate. A
			// complete refusal still merits a read-only check that no
			// identity appeared (a command can take effect before an error).
			return d.inspectRefusedExistingImport(ctx, cli, name, cause)
		}
		return cause
	}
	// Cisco documents a successful import receipt and identity readback.
	// A quiet receipt cannot establish that the device refused the import.
	if !asaMode(cli, "config") {
		return devmsg.OutcomeUnknown(op, errUnexpectedMode)
	}
	if !strings.Contains(out, "successfully") {
		return devmsg.OutcomeUnknown("ciscoasa: PKCS #12 import did not report success", nil)
	}
	if err := ctx.Err(); err != nil {
		return devmsg.OutcomeUnknown(op, err)
	}
	if _, err = cli.Run("end", ""); err != nil {
		return devmsg.OutcomeUnknown("ciscoasa: exit import configuration mode", safeCause(ctx, err))
	}
	if !asaMode(cli, "exec") {
		return devmsg.OutcomeUnknown("ciscoasa: exit import configuration mode", errUnexpectedMode)
	}
	if err := ctx.Err(); err != nil {
		return devmsg.OutcomeUnknown(op, err)
	}
	out, err = cli.Run("show crypto ca certificates "+name, "")
	if err != nil {
		return devmsg.OutcomeUnknown("ciscoasa: read imported trustpoint certificate", safeCause(ctx, err))
	}
	if !asaMode(cli, "exec") {
		return devmsg.OutcomeUnknown("ciscoasa: read imported trustpoint certificate", errUnexpectedMode)
	}
	if !identityRE.MatchString(out) {
		return devmsg.OutcomeUnknown("ciscoasa: trustpoint has no identity certificate after the import", nil)
	}
	if serial, ok := identitySerial(out); ok && serial != strings.TrimLeft(b.Leaf.SerialNumber.Text(16), "0") {
		return devmsg.OutcomeUnknown("ciscoasa: imported trustpoint holds a different certificate serial", nil)
	}
	return nil
}

// inspectRefusedExistingImport never deletes a pre-existing trustpoint.
func (d *Device) inspectRefusedExistingImport(ctx context.Context, cli *ciscocli.Session, name string, cause error) error {
	unknown := func(err error) error {
		if err != nil {
			return devmsg.OutcomeUnknown("ciscoasa: import PKCS #12: refusal; existing trustpoint state not confirmed", errors.Join(cause, safeCause(ctx, err)))
		}
		return devmsg.OutcomeUnknown("ciscoasa: import PKCS #12: refusal; existing trustpoint state not confirmed", cause)
	}
	if err := ctx.Err(); err != nil {
		return unknown(err)
	}
	if !asaMode(cli, "exec") {
		if _, err := cli.Run("end", ""); err != nil {
			return unknown(err)
		}
		if !asaMode(cli, "exec") {
			return unknown(errUnexpectedMode)
		}
	}
	if err := ctx.Err(); err != nil {
		return unknown(err)
	}
	out, err := cli.Run("show crypto ca certificates "+name, "")
	if err != nil {
		return unknown(err)
	}
	if !asaMode(cli, "exec") {
		return unknown(errUnexpectedMode)
	}
	if strings.TrimSpace(withoutCommandEcho(out, "show crypto ca certificates "+name)) != "" {
		return unknown(nil)
	}
	return cause
}

func recognizedFullConfig(cfg string) bool {
	for _, blk := range ciscocli.Blocks(cfg) {
		for _, prefix := range []string{"hostname ", "ASA Version ", "interface ", "crypto ca ", "ssl "} {
			if strings.HasPrefix(blk.Head, prefix) {
				return true
			}
		}
	}
	return false
}

// cleanRefusedImport retains the original definite import refusal only if
// subsequent readback proves a newly created trustpoint empty or absent.
// Never delete a trustpoint after an incomplete import response.
func (d *Device) cleanRefusedImport(ctx context.Context, cli *ciscocli.Session, name string, cause error) error {
	unknown := func(op string, err error) error {
		if err != nil {
			return devmsg.OutcomeUnknown(op, errors.Join(cause, safeCause(ctx, err)))
		}
		return devmsg.OutcomeUnknown(op, cause)
	}
	const note = "ciscoasa: import PKCS #12: refusal; trustpoint cleanup not confirmed"
	run := func(cmd string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		out, err := cli.Run(cmd, "")
		if err == nil {
			if mode := modeAfter(cmd, false); mode != "" && !asaMode(cli, mode) {
				return out, errUnexpectedMode
			}
		}
		return out, err
	}
	if !asaMode(cli, "exec") {
		if _, err := run("end"); err != nil {
			return unknown(note, err)
		}
	}
	// The exact name was absent in the preflight and creation was
	// acknowledged. Still check that no identity, chain or reference exists.
	empty := func() (present, valid bool, err error) {
		out, err := run("show crypto ca certificates " + name)
		if err != nil {
			return false, false, err
		}
		if strings.TrimSpace(withoutCommandEcho(out, "show crypto ca certificates "+name)) != "" {
			return false, false, nil
		}
		cfg, err := run("show running-config")
		if err != nil {
			return false, false, err
		}
		if _, valid := sslEntriesChecked(cfg); !valid || !recognizedFullConfig(cfg) {
			return false, false, nil
		}
		count := 0
		for _, blk := range ciscocli.Blocks(cfg) {
			if blk.Head == "crypto ca certificate chain "+name {
				return false, false, nil
			}
			if blk.Head == "crypto ca trustpoint "+name {
				count++
				for _, l := range blk.Lines {
					f := strings.Fields(l)
					if len(f) > 0 && f[0] == "keypair" {
						return false, false, nil
					}
				}
			}
		}
		return count == 1, count <= 1 && unused(cfg, name), nil
	}
	present, valid, err := empty()
	if err != nil {
		return unknown(note, err)
	}
	if !valid {
		return unknown("ciscoasa: import PKCS #12: refusal; trustpoint may hold certificate material, retained", nil)
	}
	if !present {
		return cause
	}
	if _, err := run("configure terminal"); err != nil {
		return unknown(note, err)
	}
	_, removeErr := run("no crypto ca trustpoint " + name + " noconfirm")
	if removeErr != nil && (!errors.Is(removeErr, ciscocli.ErrCLI) || ctx.Err() != nil || !asaMode(cli, "config")) {
		return unknown(note, removeErr)
	}
	if !asaMode(cli, "config") {
		return unknown(note, errUnexpectedMode)
	}
	if _, err := run("end"); err != nil {
		return unknown(note, err)
	}
	present, valid, err = empty()
	if err != nil {
		return unknown(note, err)
	}
	if !valid {
		return unknown(note, removeErr)
	}
	if present {
		return fmt.Errorf("%w; empty trustpoint retained, check manually", cause)
	}
	return cause
}

func (d *Device) save(ctx context.Context, cli *ciscocli.Session, progressed bool) error {
	if err := ctx.Err(); err != nil {
		if progressed {
			return devmsg.OutcomeUnknown("ciscoasa: configuration not saved", err)
		}
		return err
	}
	if !asaMode(cli, "exec") {
		if progressed {
			return devmsg.OutcomeUnknown("ciscoasa: configuration not saved", errUnexpectedMode)
		}
		return errUnexpectedMode
	}
	out, err := cli.Run("write memory", "")
	if err != nil {
		// Even a complete refusal of the save cannot undo an imported
		// identity or a running binding. Persisting the installation is
		// unconfirmed; retain the safe CLI cause without a whole-install
		// refusal marker, and stop before cleanup.
		if progressed {
			return devmsg.OutcomeUnknown("ciscoasa: write memory (running configuration not confirmed saved)", safeCause(ctx, err))
		}
		if errors.Is(err, ciscocli.ErrCLI) && !asaMode(cli, "exec") {
			return devmsg.OutcomeUnknown("ciscoasa: write memory", safeCause(ctx, err))
		}
		return phaseFailure(ctx, "ciscoasa: write memory", err, true)
	}
	if !asaMode(cli, "exec") {
		return devmsg.OutcomeUnknown("ciscoasa: write memory", errUnexpectedMode)
	}
	if !strings.Contains(out, "[OK]") {
		return devmsg.OutcomeUnknown("ciscoasa: write memory did not report [OK]", nil)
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
	if err := ctx.Err(); err != nil {
		return
	}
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
		if ctx.Err() != nil {
			return false, false
		}
		cfg, err := cli.Run("show running-config", "")
		if err != nil {
			return false, false
		}
		have, valid := sslEntriesChecked(cfg)
		if !valid || missing(have, current, ifaces) != nil {
			return false, false
		}
		if !allowed(cfg) {
			return true, false
		}
		if ctx.Err() != nil {
			return false, false
		}
		if _, err := cli.Run("configure terminal", ""); err != nil || !asaMode(cli, "config") {
			return false, false
		}
		if ctx.Err() != nil {
			return false, false
		}
		_, refused := cli.Run(cmd, "")
		if !asaMode(cli, "config") {
			return false, false
		}
		if refused != nil && !errors.Is(refused, ciscocli.ErrCLI) {
			return false, false
		}
		if ctx.Err() != nil {
			return false, false
		}
		_, err = cli.Run("end", "")
		return err == nil && asaMode(cli, "exec"), refused == nil
	}
	var removed []string
	for _, tp := range old {
		goOn, done := remove("no crypto ca trustpoint "+tp+" noconfirm", func(cfg string) bool { return unused(cfg, tp) })
		if done {
			removed = append(removed, tp)
		}
		if !goOn {
			return
		}
	}
	if len(removed) == 0 {
		return
	}
	keys := map[string]string{}
	for _, typ := range []string{"rsa", "ecdsa"} {
		if ctx.Err() != nil {
			return
		}
		if out, err := cli.Run("show crypto key mypubkey "+typ, ""); err == nil {
			for _, m := range keyNameRE.FindAllStringSubmatch(out, -1) {
				keys[m[1]] = typ
			}
		} else if !errors.Is(err, ciscocli.ErrCLI) {
			return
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
			return
		}
	}
	_ = d.save(ctx, cli, true)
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
