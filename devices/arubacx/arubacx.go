// Package arubacx rotates the AOS-CX management HTTPS certificate over SSH.
package arubacx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/sshx"
)

// Config uses an existing root CA profile; it never changes switch trust.
// Write memory persists the entire running configuration. Run rotations only
// when no other administrator or automation is changing the switch.
type Config struct {
	Host, User, KeyFile, Password, KnownHosts, TAProfile, HTTPSAddr string
}

var EnvVars = []string{
	"CERTPUSH_ARUBACX_HOST", "CERTPUSH_ARUBACX_USER",
	"CERTPUSH_ARUBACX_KEY_FILE or CERTPUSH_ARUBACX_PASSWORD",
	"CERTPUSH_ARUBACX_TA_PROFILE", "CERTPUSH_ARUBACX_KNOWN_HOSTS (optional)",
	"CERTPUSH_ARUBACX_HTTPS_ADDR (optional)",
}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("arubacx", "ARUBACX")
	c := Config{
		Host: r.Str("HOST", true), User: r.Str("USER", true),
		KeyFile: r.Str("KEY_FILE", false), Password: r.Str("PASSWORD", false),
		KnownHosts: r.Str("KNOWN_HOSTS", false), TAProfile: r.Str("TA_PROFILE", true),
		HTTPSAddr: r.Str("HTTPS_ADDR", false),
	}
	if err := r.Err(); err != nil {
		return c, err
	}
	if c.KeyFile == "" && c.Password == "" {
		return c, errors.New("arubacx: missing SSH key file or password")
	}
	return c, nil
}

type Device struct {
	cfg    Config
	ssh    sshx.Config
	addr   string
	mu     sync.Mutex
	verify func(context.Context, string, string, []byte) error
}

var _ certpush.Uploader = (*Device)(nil)

var profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)
var ownedName = regexp.MustCompile(`^certpush[0-9a-f]{24}$`)

func New(cfg Config) (*Device, error) {
	if cfg.Host == "" || cfg.User == "" || (cfg.KeyFile == "" && cfg.Password == "") {
		return nil, errors.New("arubacx: SSH host, user and authentication are required")
	}
	if !profileName.MatchString(cfg.TAProfile) {
		return nil, errors.New("arubacx: a valid, pre-existing trust anchor profile is required")
	}
	sc := sshx.Config{Host: cfg.Host, User: cfg.User, KeyFile: cfg.KeyFile, Password: cfg.Password, KnownHosts: cfg.KnownHosts}
	addr := cfg.HTTPSAddr
	if addr == "" {
		addr = net.JoinHostPort(sc.Hostname(), "443")
	} else if host, port, err := net.SplitHostPort(addr); err != nil || host == "" || port == "" {
		return nil, errors.New("arubacx: HTTPS address must be host:port")
	}
	return &Device{cfg: cfg, ssh: sc, addr: addr, verify: certpush.Verify}, nil
}

func (d *Device) Name() string    { return "arubacx" }
func (d *Device) Address() string { return d.addr }

func payload(cert certpush.Certificate) ([]byte, *x509.Certificate, error) {
	bundle := bytes.TrimSpace(cert.FullChain())
	var out bytes.Buffer
	for len(bundle) != 0 {
		block, rest := pem.Decode(bundle)
		if !bytes.HasPrefix(bundle, []byte("-----BEGIN CERTIFICATE-----")) ||
			block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, nil, errors.New("arubacx: invalid certificate chain")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, nil, errors.New("arubacx: invalid certificate chain")
		}
		pem.Encode(&out, block)
		bundle = bytes.TrimSpace(rest)
	}
	key := bytes.TrimSpace(cert.KeyPEM)
	block, rest := pem.Decode(key)
	if block == nil || !bytes.HasPrefix(key, []byte("-----BEGIN "+block.Type+"-----")) ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("arubacx: invalid private key PEM")
	}
	pair, err := tls.X509KeyPair(out.Bytes(), key)
	if err != nil {
		return nil, nil, errors.New("arubacx: invalid certificate or mismatched private key")
	}
	switch pair.PrivateKey.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey:
	default:
		return nil, nil, errors.New("arubacx: only RSA and ECDSA private keys are supported")
	}
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return nil, nil, errors.New("arubacx: could not encode the private key")
	}
	pem.Encode(&out, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return out.Bytes(), pair.Leaf, nil
}

type console struct {
	r    *bufio.Reader
	w    io.Writer
	host string
}

// pastePrompt ends the line that asks for the certificate and key (Security
// Guide, "import terminal ta-profile").
const pastePrompt = "ctrl-D:"

// negated finds words that turn a confirmation into its opposite.
var negated = regexp.MustCompile(`(?i)\b(not|no|never|cannot|unable|without|fail(s|ed|ure)?|errors?|invalid|refused|rejected)\b|n't\b`)

// imported reports whether a line of the switch's reply confirms the import.
// The Security Guide's confirmation ends with the trust anchor profile and
// the success words; a line that says so of something that didn't happen, or
// goes on after them, isn't one.
func imported(reply, profile string) bool {
	for _, line := range strings.Split(reply, "\n") {
		before, ok := strings.CutSuffix(strings.TrimSuffix(strings.TrimSpace(line), "."), " with "+profile+" and imported successfully")
		if ok && !negated.MatchString(before) {
			return true
		}
	}
	return false
}

var managerPrompt = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}#$`)

func (c *console) until(marker string) (string, error) {
	out, _, err := c.untilEither(marker, "")
	return out, err
}

// untilEither also stops at another prompt, and tells whether it did.
func (c *console) untilEither(marker, other string) (string, bool, error) {
	const max = 128 << 10
	var reply bytes.Buffer
	lineStart := 0
	for reply.Len() < max {
		b, err := c.r.ReadByte()
		if err != nil {
			return "", false, err
		}
		reply.WriteByte(b)
		if b == '\n' || b == '\r' {
			lineStart = reply.Len()
			continue
		}
		line := reply.Bytes()[lineStart:]
		if marker == "" {
			if b == '#' && managerPrompt.Match(line) {
				c.host = string(line[:len(line)-1])
				return "", false, nil
			}
		} else if string(line) == marker || marker == pastePrompt && bytes.HasSuffix(line, []byte(marker)) {
			return strings.TrimSpace(string(reply.Bytes()[:lineStart])), false, nil
		} else if other != "" && string(line) == other {
			return "", true, nil
		}
	}
	return "", false, errors.New("SSH response exceeds limit")
}

func (c *console) command(line, marker, step string) (string, error) {
	if _, err := io.WriteString(c.w, line+"\r"); err != nil {
		return "", fmt.Errorf("arubacx: %s: SSH write failed", step)
	}
	out, err := c.until(c.host + marker)
	if err != nil {
		return "", fmt.Errorf("arubacx: %s: expected CLI response not received", step)
	}
	// The PTY can echo commands even when ECHO is off at the SSH layer.
	lines := strings.Split(out, "\n")
	if strings.TrimSpace(lines[0]) == line {
		lines = lines[1:]
	}
	return strings.TrimSpace(strings.Join(lines, "\n")), nil
}

func (c *console) quiet(line, marker, step string) error {
	out, err := c.command(line, marker, step)
	if err != nil {
		return err
	}
	if out != "" {
		return fmt.Errorf("arubacx: %s: unexpected CLI response", step)
	}
	return nil
}

type application struct{ name, cert, status string }

// AOS-CX Security Guide shows the default and configured rows and the
// exact validity state: https://www.arubanetworks.com/techdocs/AOS-CX/10.10/PDF/security_8360.pdf
func readApplicationTable(text string) (application, []application, error) {
	var apps []application
	var https application
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "---") ||
			fields[0] == "Associated" {
			continue
		}
		row := application{name: fields[0]}
		// The default row: the status starts with "not" and ends with
		// "local-cert", in five words.
		if len(fields) == 5 && fields[1] == "not" && fields[4] == "local-cert" {
			row.status = "default"
		} else if len(fields) >= 3 && profileName.MatchString(fields[1]) {
			row.cert, row.status = fields[1], strings.Join(fields[2:], " ")
		} else {
			return https, nil, errors.New("arubacx: unrecognized application status")
		}
		if row.name == "https-server" {
			if https.name != "" {
				return https, nil, errors.New("arubacx: duplicate HTTPS status")
			}
			https = row
		}
		apps = append(apps, row)
	}
	if https.name == "" {
		return https, nil, errors.New("arubacx: HTTPS status is missing")
	}
	return https, apps, nil
}

func (c *console) applications(mode string) (application, []application, error) {
	out, err := c.command("show crypto pki application", mode, "check applications")
	if err != nil {
		return application{}, nil, err
	}
	return readApplicationTable(out)
}

const setHTTPS = "crypto pki application https-server certificate "

// Install checks the live HTTPS leaf before saving or removing the old
// certificate, and only removes a generated name that was previously bound to
// HTTPS and is no longer referenced by any application. Pruning is best effort
// once the new binding has been verified and saved. Keep the namespace
// certpush followed by 24 lowercase hex digits reserved for this provider.
// uploadError keeps the transport cause, but never displays raw text from
// the SSH session after it has received the private key.
func uploadError(ctx context.Context, op string, err error) error {
	// A cancelled operation can surface as EOF when SSH closes the session.
	if stop := ctx.Err(); stop != nil && !errors.Is(err, stop) {
		err = errors.Join(stop, err)
	}
	return devmsg.Upload(op, err)
}

func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	data, leaf, err := payload(cert)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client, err := sshx.Dial(ctx, d.ssh)
	if err != nil {
		return errors.New("arubacx: SSH connection or authentication failed")
	}
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		return errors.New("arubacx: cannot start SSH session")
	}
	defer s.Close()
	if err := s.RequestPty("vt100", 200, 256, ssh.TerminalModes{ssh.ECHO: 0, ssh.VEOF: 4}); err != nil {
		return errors.New("arubacx: SSH terminal rejected")
	}
	r, rErr := s.StdoutPipe()
	w, wErr := s.StdinPipe()
	if rErr != nil || wErr != nil || s.Shell() != nil {
		return errors.New("arubacx: cannot open SSH CLI")
	}
	c := console{r: bufio.NewReader(r), w: w}
	if _, err := c.until(""); err != nil {
		return errors.New("arubacx: manager prompt not received")
	}
	if err := c.quiet("no page", "#", "disable pagination"); err != nil {
		return err
	}
	old, _, err := c.applications("#")
	if err != nil {
		return err
	}
	if old.status != "valid" && old.status != "default" {
		return errors.New("arubacx: existing HTTPS binding is not valid; repair it before rotating")
	}

	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return errors.New("arubacx: cannot create certificate name")
	}
	name := "certpush" + hex.EncodeToString(id[:])
	if err := c.quiet("configure terminal", "(config)#", "enter configuration"); err != nil {
		return err
	}
	certMode := "(config-cert-" + name + ")#"
	if err := c.quiet("crypto pki certificate "+name, certMode, "create certificate entry"); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "import terminal ta-profile "+d.cfg.TAProfile+"\r"); err != nil {
		return errors.New("arubacx: could not start certificate import")
	}
	_, refused, err := c.untilEither(pastePrompt, c.host+certMode)
	if err != nil {
		return errors.New("arubacx: certificate import prompt not received")
	}
	// remove takes the new, unused entry off again, so that a failed run
	// leaves nothing that somebody's next write memory would keep.
	remove := func() string {
		if c.quiet("no crypto pki certificate "+name, "(config)#", "remove the new certificate") != nil {
			return "; the unused certificate " + name + " may be left on the switch"
		}
		return ""
	}
	abandon := func() string {
		if c.quiet("exit", "(config)#", "leave certificate mode") != nil {
			return "; the unused certificate " + name + " may be left on the switch"
		}
		return remove()
	}
	if refused {
		return fmt.Errorf("arubacx: the switch did not start the import; does the trust anchor profile %s exist?%s", d.cfg.TAProfile, abandon())
	}
	if _, err := w.Write(append(data, 4)); err != nil {
		return uploadError(ctx, "arubacx: could not send certificate and key", err)
	}
	out, err := c.until(c.host + certMode)
	if err != nil {
		return uploadError(ctx, "arubacx: certificate import outcome unknown", err)
	}
	if !imported(out, d.cfg.TAProfile) {
		return errors.New("arubacx: switch rejected certificate import; HTTPS binding not changed" + abandon())
	}
	if err := c.quiet("exit", "(config)#", "leave certificate mode"); err != nil {
		return err
	}
	if err := c.quiet(setHTTPS+name, "(config)#", "bind HTTPS certificate"); err != nil {
		return errors.New("arubacx: HTTPS binding outcome unknown; the running configuration may use the new certificate, but the startup configuration is unchanged")
	}
	rollback := func(step string) error {
		// Only this run's own binding is taken back, not one that somebody
		// made since.
		if now, _, err := c.applications("(config)#"); err != nil {
			return fmt.Errorf("arubacx: %s; the present binding could not be read, so it was left alone, check switch configuration", step)
		} else if now.cert != name {
			return fmt.Errorf("arubacx: %s; somebody else changed the HTTPS binding meanwhile, so it was left alone%s", step, remove())
		}
		cmd := setHTTPS + old.cert
		if old.status == "default" {
			// The vendor's no-form restores the application default:
			// https://www.arubanetworks.com/techdocs/AOS-CX/10.09/PDF/security_8360.pdf#page=177
			cmd = "no " + strings.TrimSpace(setHTTPS)
		}
		if err := c.quiet(cmd, "(config)#", "restore previous HTTPS binding"); err == nil {
			result, _, err := c.applications("(config)#")
			if err == nil && result == old {
				return fmt.Errorf("arubacx: %s; previous HTTPS binding restored in running configuration%s", step, remove())
			}
		}
		return fmt.Errorf("arubacx: %s; could not confirm restoration, check switch configuration", step)
	}
	current, _, err := c.applications("(config)#")
	if err != nil || current.cert != name || current.status != "valid" {
		// A failed CLI read may still have a pending response; do not send
		// additional commands if synchronization with the switch was lost.
		if err != nil {
			return errors.New("arubacx: new HTTPS binding could not be checked; the running configuration may use the new certificate, but the startup configuration is unchanged")
		}
		return rollback("new HTTPS binding is not valid")
	}
	verifyCtx, stop := context.WithTimeout(ctx, 25*time.Second)
	verifyErr := d.verify(verifyCtx, d.addr, serverName(leaf, d.addr), cert.CertPEM)
	stop()
	if verifyErr != nil {
		return rollback("HTTPS did not serve the new leaf")
	}
	if err := c.quiet("end", "#", "leave configuration"); err != nil {
		return err
	}
	if err := c.save(); err != nil {
		return err
	}
	if ownedName.MatchString(old.cert) && ctx.Err() == nil {
		c.prunePrevious(old.cert, name)
	}
	return nil
}

// The first save is the install's commit point. An interrupted prune can
// leave an unused entry, but must not turn an already saved rotation into
// a failed renewal. Recheck the references after that save, not before it.
func (c *console) prunePrevious(previous, installed string) {
	current, apps, err := c.applications("#")
	if err != nil || current.cert != installed || current.status != "valid" {
		return
	}
	for _, app := range apps {
		if app.cert == previous {
			return
		}
	}
	if c.quiet("configure terminal", "(config)#", "enter cleanup configuration") != nil ||
		c.quiet("no crypto pki certificate "+previous, "(config)#", "remove previous certpush certificate") != nil ||
		c.quiet("end", "#", "leave cleanup configuration") != nil {
		return
	}
	// An unconfirmed second save affects pruning, not the saved binding.
	_ = c.save()
}

// The AOS-CX 10.10 CLI Guide shows a standalone "Success" for write memory.
// https://www.arubanetworks.com/techdocs/AOS-CX/10.10/PDF/cli_6000-6100.pdf#page=183
// Do not treat arbitrary responses containing the word as confirmation.
func (c *console) save() error {
	out, err := c.command("write memory", "#", "save configuration")
	if err != nil || out != "Success" {
		return errors.New("arubacx: write memory did not confirm success; check running and startup configurations")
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
