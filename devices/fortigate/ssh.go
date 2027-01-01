package fortigate

// The SSH path: FortiOS's own CLI, as an alternative to the REST import.
//
// The CLI commands are the ones in FortiOS's CLI reference for
// "config vpn certificate local", "config vpn certificate ca",
// "config system global" (admin-server-cert) and "config vpn ssl settings"
// (servercert).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx"
)

// promptLine is a FortiOS CLI prompt: "FGT01 # " at the top, or
// "FGT01 (local) # " inside a config or edit block (the shape in Fortinet's
// "Upload certificate using PEM format" tip).
var promptLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]*) (?:\(([^()\r\n]*)\) )?# $`)

// adminPasswordPrompt is FortiOS asking an administrator to type their
// password again before some changes (Fortinet's troubleshooting tip on
// changing the admin password through the CLI:
// https://community.fortinet.com/fortigate-3/troubleshooting-tip-issue-with-changing-the-admin-password-through-cli-203775).
const adminPasswordPrompt = "Please enter current administrator password:"

// cliFailure is how FortiOS reports a command it didn't take: a line that
// says the command failed and gives a return code (FortiOS administration
// guide, CLI error codes:
// https://docs.fortinet.com/document/fortigate/7.6.7/administration-guide/257686/cli-error-codes).
var cliFailure = regexp.MustCompile(`(?i)command fail|return code`)

var returnCode = regexp.MustCompile(`(?i)^(?:Command fail(?:ed)?\.?[[:space:]]*)?Return code (-[0-9]+)$`)

type fortiCLI struct {
	r          *bufio.Reader
	w          io.Writer
	password   string
	host, mode string
}

// wait reads until a prompt, answering FortiOS's request for the
// administrator password with the SSH password when there is one.
type cliPrompt struct{ host, mode string }

// wait never accepts a prompted password outside a known authorized
// command. A matching prompt is required before another statement.
func (c *fortiCLI) wait(passwordAllowed bool) (string, cliPrompt, error) {
	const max = 256 << 10
	var out bytes.Buffer
	lineStart := 0
	for out.Len() < max {
		b, err := c.r.ReadByte()
		if err != nil {
			return "", cliPrompt{}, err
		}
		out.WriteByte(b)
		if b == '\n' || b == '\r' {
			lineStart = out.Len()
			continue
		}
		line := out.Bytes()[lineStart:]
		if b == ' ' {
			if m := promptLine.FindSubmatch(line); m != nil {
				return string(out.Bytes()[:lineStart]), cliPrompt{string(m[1]), string(m[2])}, nil
			}
		}
		if b == ':' && bytes.HasSuffix(line, []byte(adminPasswordPrompt)) {
			if !passwordAllowed || c.password == "" {
				return "", cliPrompt{}, errPasswordRequested
			}
			n, err := io.WriteString(c.w, c.password+"\r")
			if err == nil && n != len(c.password)+1 {
				err = io.ErrShortWrite
			}
			if err != nil {
				return "", cliPrompt{}, err
			}
			lineStart = out.Len()
		}
	}
	return "", cliPrompt{}, devmsg.Own("FortiOS answer exceeded the size limit")
}

var errPasswordRequested = errors.New("FortiOS asked for the administrator password; set CERTPUSH_FORTIGATE_SSH_PASSWORD")

// A statement is confirmed only by the same host at the expected prompt.
// A reported error can be definite only when it has recognized refusal
// syntax and the CLI remains synchronized at its prior mode (or the
// documented duplicate-CA next boundary).
func (c *fortiCLI) do(ctx context.Context, stmt, step, want string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	before := c.mode
	n, err := io.WriteString(c.w, stmt+"\r")
	if err == nil && n != len(stmt)+1 {
		err = io.ErrShortWrite
	}
	if err != nil {
		return unknownMutation(step+": SSH write failed", errors.Join(err, ctx.Err()))
	}
	out, p, err := c.wait(strings.HasPrefix(stmt, "set admin-server-cert ") || stmt == "end" && before == "global")
	if err != nil {
		op := step + ": no answer from the FortiOS CLI"
		if errors.Is(err, errPasswordRequested) {
			op += "; " + errPasswordRequested.Error()
		}
		return unknownMutation(op, errors.Join(err, ctx.Err()))
	}
	if p.host != c.host {
		return unknownMutation(step+": CLI host prompt changed", nil)
	}
	sent := map[string]bool{}
	for _, l := range strings.Split(stmt, "\n") {
		sent[strings.TrimSpace(l)] = true
	}
	var codes []int
	var failureText bool
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", "\n"), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "> "))
		if line == "" || sent[line] {
			continue
		}
		if cliFailure.MatchString(line) {
			failureText = true
		}
		if m := returnCode.FindStringSubmatch(line); m != nil {
			n, err := strconv.Atoi(m[1])
			if err != nil {
				return unknownMutation(step+": malformed CLI refusal code", nil)
			}
			codes = append(codes, n)
		}
	}
	if failureText {
		duplicateCA := stmt == "next" && want == "ca" && len(codes) == 1 && codes[0] == errCAExists
		if len(codes) != 1 || (p.mode != before && !(duplicateCA && p.mode == want)) {
			return unknownMutation(step+": CLI refusal or mode not confirmed", nil)
		}
		c.mode = p.mode
		return cliRefusal{step: step, code: codes[0]}
	}
	if p.mode != want {
		return unknownMutation(step+": unexpected CLI mode", nil)
	}
	c.mode = p.mode
	return nil
}

type cliRefusal struct {
	step string
	code int
}

func (e cliRefusal) Error() string {
	return fmt.Sprintf("%s: FortiOS refused it (return code %d)", e.step, e.code)
}
func (e cliRefusal) SafeError() string  { return e.Error() }
func (e cliRefusal) DeviceRefused()     {}
func (e cliRefusal) VendorCode() string { return strconv.Itoa(e.code) }

// Abort only a positively refused statement while verified in an edit
// block. An uncertain write or prompt must not be followed by abort/end,
// either of which may affect the configuration in an unintended mode.
func (c *fortiCLI) abortRefusedEdit(ctx context.Context, primary error, entry, table string) error {
	var refusal cliRefusal
	if !errors.As(primary, &refusal) || c.mode != entry {
		return primary
	}
	if err := ctx.Err(); err != nil {
		return unknownMutation("fortigate: refused edit was not aborted before cancellation", errors.Join(primary, err))
	}
	if err := c.do(ctx, "abort", "abort refused edit", table); err != nil {
		return unknownMutation("fortigate: abort after refusal was not confirmed", errors.Join(primary, err))
	}
	if err := c.do(ctx, "end", "close table after refused edit", ""); err != nil {
		return unknownMutation("fortigate: leaving the refused edit was not confirmed", errors.Join(primary, err))
	}
	return primary
}

// quoted is a value for a FortiOS CLI "set": PEM never holds a double quote
// or a backslash, but check, since either would end or change the value.
func quoted(v string) (string, error) {
	if strings.ContainsAny(v, "\"\\") {
		return "", errors.New("value holds a quote or backslash")
	}
	return `"` + v + `"`, nil
}

func (d *Device) installSSH(ctx context.Context, cert certpush.Certificate, name string) error {
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	lq, err1 := quoted(strings.TrimSpace(string(leaf)))
	kq, err2 := quoted(strings.TrimSpace(string(cert.KeyPEM)))
	if err1 != nil || err2 != nil || len(leaf) == 0 {
		return errors.New("fortigate: the certificate or key isn't plain PEM")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return fmt.Errorf("fortigate: SSH: %w", err)
	}
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		return errors.New("fortigate: SSH: can't start a session")
	}
	defer s.Close()
	if err := s.RequestPty("vt100", 400, 512, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return errors.New("fortigate: SSH: no terminal")
	}
	w, err := s.StdinPipe()
	if err != nil {
		return errors.New("fortigate: SSH: can't open the CLI")
	}
	r, err := s.StdoutPipe()
	if err != nil || s.Shell() != nil {
		return errors.New("fortigate: SSH: can't open the CLI")
	}
	c := &fortiCLI{r: bufio.NewReader(r), w: w, password: d.cfg.SSH.Password}
	if _, p, err := c.wait(false); err != nil || p.mode != "" {
		return devmsg.Upload("fortigate: SSH: no top-level FortiOS CLI prompt", errors.Join(safeCause(err), devmsg.Own("initial prompt not confirmed")))
	} else {
		c.host, c.mode = p.host, p.mode
	}
	steps := []struct{ stmt, step, mode string }{
		{"config vpn certificate local", "open the local certificates", "local"},
		{`edit "` + name + `"`, "add " + name, name},
		{"set private-key " + kq, "set the private key of " + name, name},
		{"set certificate " + lq, "set the certificate of " + name, name},
		{"next", "save " + name, "local"},
		{"end", "close the local certificates", ""},
	}
	for _, st := range steps {
		if err := c.do(ctx, st.stmt, st.step, st.mode); err != nil {
			err = c.abortRefusedEdit(ctx, err, name, "local")
			return fmt.Errorf("fortigate: import over SSH: %w", err)
		}
	}
	if err := d.importCAsSSH(ctx, c, chain); err != nil {
		return fmt.Errorf("fortigate: imported %s but could not import its intermediate CA certificates: %w", name, err)
	}
	published := false
	if d.cfg.AdminGUI {
		for _, st := range []struct{ stmt, step, mode string }{
			{"config system global", "open system global", "global"},
			{`set admin-server-cert "` + name + `"`, "set admin-server-cert", "global"},
			{"end", "apply system global", ""},
		} {
			if err := c.do(ctx, st.stmt, st.step, st.mode); err != nil {
				// set was acknowledged; an incomplete end is not proof
				// that the binding remained unchanged.
				if st.stmt == "end" && !errors.Is(err, certpush.ErrOutcomeUnknown) {
					err = unknownMutation("fortigate: admin GUI setting was acknowledged but end was not confirmed", err)
				}
				return fmt.Errorf("fortigate: imported %s but could not set it for the admin GUI: %w", name, err)
			}
		}
		published = true
	}
	if d.cfg.SSLVPN {
		for _, st := range []struct{ stmt, step, mode string }{
			{"config vpn ssl settings", "open SSL VPN settings", "settings"},
			{`set servercert "` + name + `"`, "set servercert", "settings"},
			{"end", "apply SSL VPN settings", ""},
		} {
			if err := c.do(ctx, st.stmt, st.step, st.mode); err != nil {
				if (published || st.stmt == "end") && !errors.Is(err, certpush.ErrOutcomeUnknown) {
					err = partialBinding("fortigate: SSL VPN binding not confirmed", err)
				}
				return fmt.Errorf("fortigate: imported %s but could not set it for SSL VPN: %w", name, err)
			}
		}
	}

	_, _ = io.WriteString(w, "exit\r")
	return nil
}

// importCAsSSH adds each intermediate as a CA certificate named after its
// SHA-256, so FortiOS sends it with the server certificate. A CA that is
// already there (return code -328, as in the REST API) is fine.
func (d *Device) importCAsSSH(ctx context.Context, c *fortiCLI, chain []byte) error {
	rest := chain
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		sum := sha256.Sum256(b.Bytes)
		name := d.cfg.NamePrefix + "-ca-" + hex.EncodeToString(sum[:4])
		q, err := quoted(strings.TrimSpace(string(pem.EncodeToMemory(b))))
		if err != nil {
			return err
		}
		for _, st := range []struct{ stmt, step, mode string }{
			{"config vpn certificate ca", "open the CA certificates", "ca"},
			{`edit "` + name + `"`, "add " + name, name},
			{"set ca " + q, "set the CA certificate " + name, name},
		} {
			if err := c.do(ctx, st.stmt, st.step, st.mode); err != nil {
				return c.abortRefusedEdit(ctx, err, name, "ca")
			}
		}
		if err := c.do(ctx, "next", "save "+name, "ca"); err != nil {
			var refused cliRefusal
			if !errors.As(err, &refused) || refused.code != errCAExists {
				return c.abortRefusedEdit(ctx, err, name, "ca")
			}
			// A definite duplicated CA can leave the edit open. Exit
			// that known edit without saving; never guess at a prompt.
			if c.mode == name {
				if e := c.do(ctx, "abort", "abort duplicate CA edit", "ca"); e != nil {
					return unknownMutation("fortigate: duplicate CA edit cleanup not confirmed", errors.Join(err, e))
				}
			}
		}
		if err := c.do(ctx, "end", "close the CA certificates", ""); err != nil {
			return err
		}
	}
}
