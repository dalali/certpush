// Package apcnmc renews the web certificate of an APC (Schneider Electric)
// Network Management Card 3 (AP9640, AP9641, AP9643 and UPS models with an
// embedded NMC3) over SSH.
//
// It uses the NMC3 command-line steps from Schneider Electric's NMC3 CLI
// Guide (990-91149): "ssl csr -CN ..." has the card make a CSR with its
// current key and save it in its ssl folder, the CA signs it, the signed
// certificate is copied into that folder with SCP and installed with
// "ssl cert -i", and "reboot -Y" restarts the card's management interface
// so the web server picks it up. The UPS keeps powering its load meanwhile.
//
// Like the open-source apc-p15-tool, which installs certificates on NMC3
// cards over SSH, every step uses its own SSH connection and the SCP
// transfers don't wait for an exit status.
//
// The "ssl" command needs recent NMC3 firmware: if the card answers
// "Command Not Found", update it. NMC2 cards (AP9630, AP9631, AP9635) only
// take Schneider's .p15 format and aren't covered by this provider.
package apcnmc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/served"
	"github.com/dalali/certpush/internal/sshx"
)

// Config holds the settings for one card.
type Config struct {
	SSH sshx.Config
	// CSRFile and CertFile are the file names used on the card. A bare name
	// is in the card's ssl directory. Defaults "certpush.csr" and
	// "certpush.crt".
	CSRFile  string
	CertFile string
	// Reboot reboots the card after the import so the new certificate is
	// served. ConfigFromEnv sets it to true unless CERTPUSH_APC_REBOOT says
	// otherwise; New does not change it, so library callers must set it.
	Reboot bool
	// HTTPSAddr is where the card serves HTTPS; default host:443.
	HTTPSAddr string
	// Prompt is the CLI prompt. Default "apc>".
	Prompt  string
	Timeout time.Duration
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_APC_HOST", "CERTPUSH_APC_USER", "CERTPUSH_APC_PASSWORD or CERTPUSH_APC_KEY_FILE",
	"CERTPUSH_APC_KNOWN_HOSTS (optional)", "CERTPUSH_APC_INSECURE_HOST_KEY (optional)",
	"CERTPUSH_APC_REBOOT (optional, default true)", "CERTPUSH_APC_HTTPS_ADDR (optional)"}

// ConfigFromEnv reads the CERTPUSH_APC_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("apc", "APC")
	c := Config{
		SSH: sshx.Config{
			Host: r.Str("HOST", true), User: r.Str("USER", true),
			Password: r.Str("PASSWORD", false), KeyFile: r.Str("KEY_FILE", false),
			KnownHosts: r.Str("KNOWN_HOSTS", false), InsecureHostKey: r.Bool("INSECURE_HOST_KEY", false),
		},
		Reboot:    r.Bool("REBOOT", true),
		HTTPSAddr: r.Str("HTTPS_ADDR", false),
	}
	if err := r.Err(); err != nil {
		return c, err
	}
	if c.SSH.Password == "" && c.SSH.KeyFile == "" {
		return c, fmt.Errorf("apc: missing settings: CERTPUSH_APC_PASSWORD or CERTPUSH_APC_KEY_FILE")
	}
	return c, nil
}

// Device is an NMC3 card.
type Device struct {
	cfg           Config
	mu            sync.Mutex
	pending       *x509.CertificateRequest
	needsValidCSR bool
	verifyWait    time.Duration
}

var _ certpush.CSRDevice = (*Device)(nil)

// New returns an NMC3 device.
func New(cfg Config) (*Device, error) {
	if cfg.SSH.Host == "" || cfg.SSH.User == "" {
		return nil, fmt.Errorf("apc: host and user are required")
	}
	if cfg.CSRFile == "" {
		cfg.CSRFile = "certpush.csr"
	}
	if cfg.CertFile == "" {
		cfg.CertFile = "certpush.crt"
	}
	if cfg.Prompt == "" {
		cfg.Prompt = "apc>"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Minute
	}
	if cfg.Timeout < 0 {
		return nil, errors.New("apc: positive timeout required")
	}
	if !validRemotePath(cfg.CSRFile) || !validRemotePath(cfg.CertFile) || path.Clean("/"+strings.TrimPrefix(onCard(cfg.CSRFile), "/")) == path.Clean("/"+strings.TrimPrefix(onCard(cfg.CertFile), "/")) {
		return nil, errors.New("apc: separate safe CSR and certificate file names required")
	}
	return &Device{cfg: cfg, verifyWait: 5 * time.Minute}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "apc" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	return net.JoinHostPort(d.cfg.SSH.Hostname(), "443")
}

// The NMC3 CLI guide defines a response code at the start of a response
// line, rather than any occurrence in arbitrary device text. A conflicting
// or incomplete receipt cannot confirm a certificate mutation.
var codeRE = regexp.MustCompile(`(?m)^[ \t]*(E[0-9]{3})(?:[ \t]*:|[ \t]*\r?$)`)

func responseCode(out string) (string, bool) {
	matches := codeRE.FindAllStringSubmatch(out, -1)
	if len(matches) != 1 {
		return "", false
	}
	return matches[0][1], true
}
func cliOperation(cmd string) string {
	switch {
	case strings.HasPrefix(cmd, "ssl csr "):
		return "ssl csr"
	case strings.HasPrefix(cmd, "ssl cert -i "):
		return "ssl cert import"
	default:
		return "management command"
	}
}

type cliRefusal struct{ op, code string }

func (e *cliRefusal) Error() string {
	if e.code == "E101" && e.op != "reboot" {
		return "apc: " + e.op + ": the card's firmware has no ssl command; update the NMC3 firmware"
	}
	return "apc: " + e.op + " refused (" + e.code + ")"
}
func (e *cliRefusal) SafeError() string  { return e.Error() }
func (e *cliRefusal) DeviceRefused()     {}
func (e *cliRefusal) VendorCode() string { return e.code }

func knownRefusal(code string) bool { return len(code) == 4 && (code[1] == '1' || code[1] == '2') }

var promptPrefix = regexp.MustCompile(`^[A-Za-z0-9_.-]+@$`)

// A few firmware releases omit the documented E101 code. Accept only
// the exact standalone refusal line, ignoring the optional long-prompt
// prefix left by the shared shell parser. Other text is not proof.
func textualMissingCommand(out string) (found, only bool) {
	only = true
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			continue
		case strings.EqualFold(line, "command not found"):
			if found {
				only = false
			}
			found = true
		case promptPrefix.MatchString(line):
			continue
		default:
			only = false
		}
	}
	return found, only
}

func checkCLI(cmd, out string) error {
	op := cliOperation(cmd)
	code, ok := responseCode(out)
	found, only := textualMissingCommand(out)
	if !ok {
		if len(codeRE.FindAllStringSubmatch(out, -1)) == 0 && found && only {
			return &cliRefusal{op, "E101"}
		}
		return devmsg.OutcomeUnknown("apc: "+op+": invalid or contradictory command response", nil)
	}
	switch code {
	case "E000", "E001", "E002":
		if found {
			return devmsg.OutcomeUnknown("apc: "+op+": contradictory command response", nil)
		}
		return nil
	}
	if knownRefusal(code) {
		return &cliRefusal{op, code}
	}
	return devmsg.OutcomeUnknown("apc: "+op+": unsupported command response", nil)
}

var filePart = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func validRemotePath(name string) bool {
	if name == "" || len(name) > 512 {
		return false
	}
	name = strings.TrimPrefix(name, "/")
	for _, part := range strings.Split(name, "/") {
		if part == "." || part == ".." || strings.HasPrefix(part, "-") || !filePart.MatchString(part) {
			return false
		}
	}
	return true
}

// onCard returns the path of a card file: bare names are in the ssl directory.
func onCard(name string) string {
	if strings.Contains(name, "/") {
		return name
	}
	return "/ssl/" + name
}

// safeAPCCause preserves typed cancellation/transport facts without a
// returned error tree that could retain CLI output, address or login text.
type apcTimeout struct{}

func (apcTimeout) Error() string   { return "timed out" }
func (apcTimeout) Timeout() bool   { return true }
func (apcTimeout) Temporary() bool { return false }
func safeAPCCause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var keyErr *knownhosts.KeyError
	if errors.As(err, &keyErr) {
		facts = append(facts, devmsg.Own("SSH host key verification failed; check configured known_hosts"))
	}
	var op *net.OpError
	if errors.As(err, &op) && op != nil && op.Op == "dial" {
		facts = append(facts, &net.OpError{Op: "dial", Err: devmsg.Own("could not open SSH connection")})
	}
	var n net.Error
	if errors.As(err, &n) && n.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, apcTimeout{})
	}
	if len(facts) == 0 {
		return devmsg.Own("SSH operation did not complete")
	}
	return errors.Join(facts...)
}

// run sends one CLI command on its own SSH connection. A failure opening
// the connection or shell precedes the command; after attempting the line
// write, a missing complete receipt cannot establish refusal or success.
func (d *Device) run(ctx context.Context, cmd string) (string, error) {
	work, cancel := context.WithTimeout(ctx, d.cfg.Timeout)
	defer cancel()
	if err := work.Err(); err != nil {
		return "", err
	}
	op := "apc: " + cliOperation(cmd)
	client, err := sshx.Dial(work, d.cfg.SSH)
	if err != nil {
		return "", devmsg.Upload(op, errors.Join(safeAPCCause(err), work.Err()))
	}
	defer client.Close()
	stop := context.AfterFunc(work, func() { _ = client.Close() })
	defer stop()
	sh, err := sshx.OpenShell(client, d.cfg.Prompt, d.cfg.Timeout)
	if err != nil {
		return "", devmsg.Upload(op, errors.Join(safeAPCCause(err), work.Err()))
	}
	defer sh.Close()
	if err := work.Err(); err != nil {
		return "", err
	}
	out, err := sh.Command(cmd, d.cfg.Timeout)
	if err != nil {
		return "", devmsg.OutcomeUnknown(op, errors.Join(safeAPCCause(err), work.Err()))
	}
	disposition := checkCLI(cmd, out)
	if errors.Is(disposition, certpush.ErrOutcomeUnknown) && work.Err() != nil {
		disposition = errors.Join(disposition, work.Err())
	}
	return out, disposition
}

// Names in an appliance CSR are explicit identities, not just wildcard
// coverage, and DNS/IP SANs must retain their distinct types.
func sameName(a, b string) bool {
	ai, bi := net.ParseIP(a), net.ParseIP(b)
	if ai != nil || bi != nil {
		return ai != nil && bi != nil && ai.Equal(bi)
	}
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}
func containsNames(want, dns []string, ips []net.IP) bool {
	for _, name := range want {
		found := false
		if ip := net.ParseIP(name); ip != nil {
			for _, got := range ips {
				if ip.Equal(got) {
					found = true
					break
				}
			}
		} else {
			for _, got := range dns {
				if net.ParseIP(got) == nil && sameName(name, got) {
					found = true
					break
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// APC custom CSR requests enumerate precisely the requested identities.
// Extra DNS/IP SANs would otherwise be sent to the CA as additional orders.
func exactNames(want, dns []string, ips []net.IP) bool {
	if !containsNames(want, dns, ips) {
		return false
	}
	for _, got := range dns {
		if net.ParseIP(got) != nil {
			return false
		}
		found := false
		for _, name := range want {
			if net.ParseIP(name) == nil && sameName(got, name) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	for _, got := range ips {
		found := false
		for _, name := range want {
			if ip := net.ParseIP(name); ip != nil && ip.Equal(got) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func fieldMatches(want string, got []string) bool {
	return want == "" || (len(got) == 1 && got[0] == want)
}

// The NMC3 CSR command documents DNS/IP SANs only. Do not pass opaque
// alternate identity types to the CA, even if x509 does not expose them.
func supportedTLSNames(extensions []pkix.Extension) bool {
	count := 0
	for _, ext := range extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		count++
		if count != 1 {
			return false
		}
		var seq asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &seq)
		if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound || len(seq.Bytes) == 0 {
			return false
		}
		for b := seq.Bytes; len(b) > 0; {
			var name asn1.RawValue
			next, err := asn1.Unmarshal(b, &name)
			if err != nil || name.Class != asn1.ClassContextSpecific || name.IsCompound || (name.Tag != 2 && name.Tag != 7) {
				return false
			}
			b = next
		}
	}
	return count == 1
}

func validCSR(raw []byte, req certpush.CSRRequest, names []string) (*x509.CertificateRequest, error) {
	trim := bytes.TrimSpace(raw)
	b, rest := pem.Decode(trim)
	if !bytes.HasPrefix(trim, []byte("-----BEGIN CERTIFICATE REQUEST-----")) || bytes.Count(trim, []byte("-----BEGIN ")) != 1 || b == nil || b.Type != "CERTIFICATE REQUEST" || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, devmsg.Own("apc: returned file is not a PEM CSR")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, devmsg.Own("apc: invalid or unsigned CSR")
	}
	count := 0
	for _, attr := range csr.Subject.Names {
		if attr.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) {
			count++
		}
	}
	if count != 1 || !sameName(csr.Subject.CommonName, req.CommonName) || !exactNames(names, csr.DNSNames, csr.IPAddresses) || !supportedTLSNames(csr.Extensions) ||
		!fieldMatches(req.Organization, csr.Subject.Organization) || !fieldMatches(req.OrgUnit, csr.Subject.OrganizationalUnit) || !fieldMatches(req.Country, csr.Subject.Country) {
		return nil, devmsg.Own("apc: returned CSR subject or requested TLS names do not match")
	}
	switch key := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 {
			return nil, devmsg.Own("apc: CSR RSA key is too small")
		}
	case *ecdsa.PublicKey:
		if key.Params().BitSize < 256 {
			return nil, devmsg.Own("apc: CSR EC key is too small")
		}
	default:
		return nil, devmsg.Own("apc: unsupported CSR key type")
	}
	return csr, nil
}

// GenerateCSR uses the appliance's existing key, then validates the
// downloaded request before returning it to the CA.
func (d *Device) GenerateCSR(ctx context.Context, req certpush.CSRRequest) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.CommonName == "" {
		return nil, fmt.Errorf("apc: a common name is required")
	}
	if !validRemotePath(d.cfg.CSRFile) {
		return nil, devmsg.Own("apc: invalid CSR file name")
	}
	if req.KeyAlgorithm != "" || req.KeyBitLength != 0 {
		return nil, devmsg.Own("apc: this CSR command uses the card's existing key")
	}
	// Values are one CLI line, with the documented double-quoted form for
	// multiple words. Reject an option/quote/control injection rather than
	// silently transforming a requested identity.
	for _, v := range append([]string{req.CommonName, req.Organization, req.OrgUnit, req.Country}, req.AlternativeNames...) {
		if strings.IndexFunc(v, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
		}) >= 0 || strings.ContainsAny(v, `\"`) || strings.HasPrefix(strings.TrimSpace(v), "-") {
			return nil, fmt.Errorf("apc: a CSR value holds an unsupported character or option")
		}
	}
	args := []string{"ssl", "csr", "-CN", quoteArg(req.CommonName)}
	if req.Organization != "" {
		args = append(args, "-O", quoteArg(req.Organization))
	}
	if req.OrgUnit != "" {
		args = append(args, "-OU", quoteArg(req.OrgUnit))
	}
	if req.Country != "" {
		args = append(args, "-C", quoteArg(req.Country))
	}
	var names []string
	seen := map[string]bool{}
	for _, n := range append([]string{req.CommonName}, req.AlternativeNames...) {
		if n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
			args = append(args, "-san", quoteArg(n))
		}
	}
	args = append(args, d.cfg.CSRFile)
	d.pending = nil
	d.needsValidCSR = true
	if _, err := d.run(ctx, strings.Join(args, " ")); err != nil {
		return nil, err
	}
	unknown := func(err error) error {
		// The generation was acknowledged but the returned CSR is unavailable
		// or unusable. Do not sign or use a previous request in this Device.
		return fmt.Errorf("apc: CSR generation outcome unknown: %w: %w", err, certpush.ErrOutcomeUnknown)
	}
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return nil, unknown(devmsg.Upload("apc: copy CSR", errors.Join(safeAPCCause(err), ctx.Err())))
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	csr, err := scpGetContext(ctx, client, onCard(d.cfg.CSRFile), d.cfg.Timeout)
	var refused *scpRefusal
	if errors.As(err, &refused) && refused.missing && !strings.Contains(d.cfg.CSRFile, "/") {
		// Only a complete missing-file answer warrants the documented legacy
		// bare-name read, never a malformed/partial transfer.
		csr, err = scpGetContext(ctx, client, d.cfg.CSRFile, d.cfg.Timeout)
	}
	if err != nil {
		return nil, unknown(devmsg.Upload("apc: copy CSR from the card", err))
	}
	parsed, err := validCSR(csr, req, names)
	if err != nil {
		return nil, unknown(err)
	}
	d.pending = parsed
	d.needsValidCSR = false
	return csr, nil
}

// certificateChain validates the exact upload bytes. pem.Decode can skip
// malformed leading blocks, so check each consumed block and its linkage.
func certificateChain(full []byte) ([]*x509.Certificate, error) {
	if len(full) == 0 || len(full) > 1<<20 {
		return nil, devmsg.Own("apc: expected a bounded certificate chain")
	}
	var chain []*x509.Certificate
	for rest := bytes.TrimSpace(full); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) || len(chain) == 10 {
			return nil, devmsg.Own("apc: invalid certificate chain")
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return nil, devmsg.Own("apc: invalid certificate PEM")
		}
		crt, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, devmsg.Own("apc: invalid certificate DER")
		}
		if len(chain) == 0 && crt.IsCA {
			return nil, devmsg.Own("apc: expected a leaf certificate")
		}
		if len(chain) > 0 && chain[len(chain)-1].CheckSignatureFrom(crt) != nil {
			return nil, devmsg.Own("apc: certificate chain must be ordered leaf first")
		}
		chain = append(chain, crt)
		rest = bytes.TrimSpace(next)
	}
	if len(chain) == 0 {
		return nil, devmsg.Own("apc: empty certificate chain")
	}
	return chain, nil
}

// ImportSigned stages the certificate, imports it once, and activates it
// if requested. A new Device may import a certificate for the card's
// existing key; a failed/ambiguous local CSR or import cannot use an old one.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.needsValidCSR {
		return devmsg.Own("apc: generate a valid CSR before retrying import")
	}
	if len(cert.KeyPEM) != 0 {
		return devmsg.Own("apc: private keys are never uploaded to the card")
	}
	if !validRemotePath(d.cfg.CertFile) {
		return devmsg.Own("apc: invalid certificate file name")
	}
	if len(bytes.TrimSpace(cert.CertPEM)) == 0 {
		return devmsg.Own("apc: expected a leaf certificate")
	}
	full := cert.FullChain()
	chain, err := certificateChain(full)
	if err != nil {
		return err
	}
	if d.pending != nil {
		leaf := chain[0]
		names := append([]string(nil), d.pending.DNSNames...)
		for _, ip := range d.pending.IPAddresses {
			names = append(names, ip.String())
		}
		if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, d.pending.RawSubjectPublicKeyInfo) || !exactNames(names, leaf.DNSNames, leaf.IPAddresses) || !supportedTLSNames(leaf.Extensions) {
			return devmsg.Own("apc: signed leaf does not match the appliance CSR key or TLS names")
		}
	}
	guardUnknown := func(err error) error {
		if errors.Is(err, certpush.ErrOutcomeUnknown) {
			d.pending = nil
			d.needsValidCSR = true
		}
		return err
	}
	path := onCard(d.cfg.CertFile)
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return devmsg.Upload("apc: copy certificate to the card", errors.Join(safeAPCCause(err), ctx.Err()))
	}
	err = scpPutContext(ctx, client, path, full, d.cfg.Timeout)
	_ = client.Close()
	if err != nil {
		if marker := ctx.Err(); marker != nil && !errors.Is(err, marker) {
			err = errors.Join(err, marker)
		}
		return guardUnknown(devmsg.Upload("apc: copy certificate to the card", err))
	}
	if _, err := d.run(ctx, "ssl cert -i "+path); err != nil {
		return guardUnknown(devmsg.Upload("apc: import certificate", err))
	}
	d.pending = nil
	if !d.cfg.Reboot {
		return nil
	}
	err = d.reboot(ctx)
	if err == nil {
		return nil
	}
	// The import has been acknowledged, but activation may still be
	// pending. Reconcile only a possibly executed reboot against the exact
	// served leaf; never send another reboot/import after a lost response.
	failed := fmt.Errorf("apc: certificate imported; activation outcome unknown: %w: %w", err, certpush.ErrOutcomeUnknown)
	if errors.Is(err, errRebootLost) && ctx.Err() == nil && d.verifyWait > 0 {
		failed = served.Within(ctx, d.verifyWait, &url.URL{Scheme: "https", Host: d.Address()}, cert.CertPEM, failed)
		if failed == nil {
			return nil
		}
	}
	return guardUnknown(failed)
}

var errRebootLost = errors.New("apc: reboot acknowledgement unavailable")

// reboot restarts the management interface only. An explicit E102/E103
// can permit the legacy interactive form; ambiguous replies never do.
func (d *Device) reboot(ctx context.Context) error {
	work, cancel := context.WithTimeout(ctx, d.cfg.Timeout)
	defer cancel()
	if err := work.Err(); err != nil {
		return err
	}
	client, err := sshx.Dial(work, d.cfg.SSH)
	if err != nil {
		return devmsg.Upload("apc: reboot", errors.Join(safeAPCCause(err), work.Err()))
	}
	defer client.Close()
	stop := context.AfterFunc(work, func() { _ = client.Close() })
	defer stop()
	sh, err := sshx.OpenShell(client, d.cfg.Prompt, d.cfg.Timeout)
	if err != nil {
		return devmsg.Upload("apc: reboot", errors.Join(safeAPCCause(err), work.Err()))
	}
	defer sh.Close()
	if err = work.Err(); err != nil {
		return err
	}
	phase, finish := context.WithTimeout(work, rebootWait)
	defer finish()
	stopPhase := context.AfterFunc(phase, func() { _ = client.Close() })
	defer stopPhase()
	out, err := sh.Command("reboot -Y", rebootWait)
	if err != nil {
		cause := errors.Join(safeAPCCause(err), phase.Err())
		if sessionDropped(err) && phase.Err() == nil {
			return errors.Join(errRebootLost, cause)
		}
		return fmt.Errorf("apc: reboot: no sign that the card restarted: %w", cause)
	}
	code, ok := responseCode(out)
	missing, _ := textualMissingCommand(out)
	if !ok || (missing && code != "E101") {
		return errors.Join(devmsg.Own("apc: reboot response unconfirmed"), phase.Err())
	}
	switch code {
	case "E000", "E001", "E002":
		return nil
	case "E102", "E103":
	default:
		if knownRefusal(code) {
			return &cliRefusal{"reboot", code}
		}
		return errors.Join(devmsg.Own("apc: reboot response unconfirmed"), phase.Err())
	}
	if err = phase.Err(); err != nil {
		return err
	}
	if err = sh.Send("reboot"); err != nil {
		return devmsg.Upload("apc: reboot", errors.Join(safeAPCCause(err), phase.Err()))
	}
	prompt, err := sh.Expect("YES", rebootWait)
	if err == nil {
		// The complete prompt, not just an occurrence of YES, authorizes
		// the interactive confirmation. Both reads share one wait budget.
		deadline, _ := phase.Deadline()
		remaining := time.Until(deadline)
		if remaining <= 0 {
			err = context.DeadlineExceeded
		} else {
			var tail string
			tail, err = sh.Expect(":", remaining)
			prompt += tail
		}
	}
	if err != nil || !validRebootPrompt(prompt) {
		return fmt.Errorf("apc: reboot: no confirmation prompt: %w", errors.Join(safeAPCCause(err), phase.Err(), devmsg.Own("confirmation unavailable")))
	}
	if err = phase.Err(); err != nil {
		return err
	}
	// A successful line write is not proof that the card acted on YES.
	// The legacy form generally closes the SSH connection; the caller
	// verifies the exact served leaf instead of guessing from a delay.
	err = sh.Send("YES")
	return errors.Join(errRebootLost, safeAPCCause(err), phase.Err())
}

// The documented legacy confirmation requests YES/Y to proceed. Match
// a complete confirmation line, never a rejection merely mentioning YES.
// https://iportal.se.com/Contents/docs/UPS_MLAN-9F8NYD_R6_EN.PDF
func validRebootPrompt(out string) bool {
	codes := codeRE.FindAllStringSubmatch(out, -1)
	if len(codes) > 1 {
		return false
	}
	if len(codes) == 1 && codes[0][1] != "E000" && codes[0][1] != "E001" {
		return false
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(lines[len(lines)-1]), ":")))
	last = strings.Join(strings.Fields(last), " ")
	switch last {
	case "enter 'yes' or 'y' to continue or <enter> to cancel",
		"enter 'yes' to continue or <enter> to cancel",
		"enter yes or y to continue or <enter> to cancel",
		"enter \"yes\" or \"y\" to continue or <enter> to cancel",
		"type yes to restart":
		return true
	}
	return false
}

// rebootWait is how long a reboot command may take to answer.
var rebootWait = 30 * time.Second

// sessionDropped reports whether err means the card closed the connection.
func sessionDropped(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET)
}

func quoteArg(s string) string {
	if strings.ContainsAny(s, " \t;|&<>") {
		return `"` + s + `"`
	}
	return s
}
