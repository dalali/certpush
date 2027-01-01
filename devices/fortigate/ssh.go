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
	"slices"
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
// "Upload certificate using PEM format" tip). It ends with "$" for an
// administrator whose profile isn't unrestricted
// (https://community.fortinet.com/fortigate-3/technical-tip-understanding-the-difference-between-and-in-fortigate-cli-or-ssh-212272),
// and a "~" stands for the part of a long name that isn't shown
// (Fortinet's "Changing the host name",
// https://docs.fortinet.com/document/fortianalyzer/7.6.1/administration-guide/106632/changing-the-host-name).
var promptLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.~-]*) (?:\(([^()\r\n]*)\) )?[#$] $`)

// shownAs reports whether a prompt that shows shown can stand for name:
// the name itself, or its start and end around one "~".
func shownAs(shown, name string) bool {
	if shown == name {
		return true
	}
	head, tail, cut := strings.Cut(shown, "~")
	return cut && len(head) > 0 && len(head)+len(tail) < len(name) &&
		strings.HasPrefix(name, head) && strings.HasSuffix(name, tail)
}

// sameHost reports whether two prompts can be of one host: a long name may
// be shortened more inside a config or edit block.
func sameHost(a, b string) bool {
	if shownAs(a, b) || shownAs(b, a) {
		return true
	}
	headA, tailA, cutA := strings.Cut(a, "~")
	headB, tailB, cutB := strings.Cut(b, "~")
	return cutA && cutB && (strings.HasPrefix(headA, headB) || strings.HasPrefix(headB, headA)) &&
		(strings.HasSuffix(tailA, tailB) || strings.HasSuffix(tailB, tailA))
}

// morePrompt is the pager of an administrator's terminal, and bannerPrompt
// the question after a login with a post-login banner.
const (
	morePrompt   = "--More--"
	bannerPrompt = "to accept):"
)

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
	const max = 4 << 20 // a listing of local certificates holds each with its key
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
		if b == '-' && bytes.HasSuffix(line, []byte(morePrompt)) {
			if _, err := io.WriteString(c.w, " "); err != nil {
				return "", cliPrompt{}, err
			}
			continue
		}
		if b == ':' && c.host == "" && bytes.HasSuffix(line, []byte(bannerPrompt)) {
			return "", cliPrompt{}, errBanner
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

var errPasswordRequested = devmsg.Own("FortiOS asked for the administrator password; set CERTPUSH_FORTIGATE_SSH_PASSWORD")

// passwordNeeded is an open outcome whose text says which setting is
// missing.
type passwordNeeded struct{ err error }

func (e passwordNeeded) Error() string     { return e.err.Error() }
func (e passwordNeeded) SafeError() string { return e.err.Error() }
func (e passwordNeeded) Unwrap() error     { return e.err }

// Accepting a banner is a person's decision, so certpush doesn't.
var errBanner = devmsg.Own("FortiOS asks to accept a banner after the login, which certpush leaves to a person; turn off post-login-banner, or use the REST API")

// A statement is confirmed only by the same host at the expected prompt.
// A reported error can be definite only when it has recognized refusal
// syntax and the CLI remains synchronized at its prior mode (or the
// documented duplicate-CA next boundary).
// want holds the modes that confirm it; the prompt may show one shortened.
func (c *fortiCLI) do(ctx context.Context, stmt, step string, want ...string) error {
	_, err := c.ask(ctx, stmt, step, want...)
	return err
}

// ask is do with what FortiOS printed, which can hold keys: never put it
// into an error.
func (c *fortiCLI) ask(ctx context.Context, stmt, step string, want ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%s: %w", step, err)
	}
	before := c.mode
	n, err := io.WriteString(c.w, stmt+"\r")
	if err == nil && n != len(stmt)+1 {
		err = io.ErrShortWrite
	}
	if err != nil {
		return "", unknownMutation(step+": SSH write failed", errors.Join(err, ctx.Err()))
	}
	out, p, err := c.wait(strings.HasPrefix(stmt, "set admin-server-cert ") || stmt == "end" && before == "global")
	if err != nil {
		op := step + ": no answer from the FortiOS CLI"
		if errors.Is(err, errPasswordRequested) {
			// What to change has to stay readable through every wrapper.
			return "", passwordNeeded{unknownMutation(step+": "+errPasswordRequested.Error(), ctx.Err())}
		}
		return "", unknownMutation(op, errors.Join(err, ctx.Err()))
	}
	if !sameHost(p.host, c.host) {
		return "", unknownMutation(step+": CLI host prompt changed", nil)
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
				return "", unknownMutation(step+": malformed CLI refusal code", nil)
			}
			codes = append(codes, n)
		}
	}
	if failureText {
		duplicateCA := stmt == "next" && slices.Equal(want, []string{"ca"}) && len(codes) == 1 && codes[0] == errCAExists
		stayed := shownAs(p.mode, before)
		if len(codes) != 1 || !stayed && !(duplicateCA && p.mode == "ca") {
			return "", unknownMutation(step+": CLI refusal or mode not confirmed", nil)
		}
		if !stayed {
			c.mode = "ca"
		}
		return "", cliRefusal{step: step, code: codes[0]}
	}
	i := slices.IndexFunc(want, func(mode string) bool { return shownAs(p.mode, mode) })
	if i < 0 {
		return "", unknownMutation(step+": unexpected CLI mode", nil)
	}
	c.mode = want[i]
	return out, nil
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
// "abort" exits without saving
// (https://docs.fortinet.com/document/fortigate/6.2.0/cookbook/627485);
// that page doesn't say whether the table around the entry stays open, so
// both prompts are taken and "end" is sent only when it does.
func (c *fortiCLI) abortRefusedEdit(ctx context.Context, primary error, entry, table string) error {
	var refusal cliRefusal
	if !errors.As(primary, &refusal) || c.mode != entry {
		return primary
	}
	if err := ctx.Err(); err != nil {
		return unknownMutation("fortigate: refused edit was not aborted before cancellation", errors.Join(primary, err))
	}
	if err := c.do(ctx, "abort", "abort refused edit", table, ""); err != nil {
		return unknownMutation("fortigate: abort after refusal was not confirmed", errors.Join(primary, err))
	}
	if c.mode == "" {
		return primary
	}
	if err := c.do(ctx, "end", "close table after refused edit", ""); err != nil {
		return unknownMutation("fortigate: leaving the refused edit was not confirmed", errors.Join(primary, err))
	}
	return primary
}

// quoted is a value for a FortiOS CLI "set": PEM never holds a double quote
// or a backslash, but check, since either would end or change the value. A
// file with Windows line ends loses its carriage returns, because one of
// them sends the line.
func quoted(v string) (string, error) {
	v = strings.ReplaceAll(v, "\r", "")
	if strings.ContainsAny(v, "\"\\") {
		return "", errors.New("value holds a quote or backslash")
	}
	return `"` + v + `"`, nil
}

// installSSH imports the certificate as name, or finds the name it is
// already stored under, and switches to it. It returns the name in use.
func (d *Device) installSSH(ctx context.Context, cert certpush.Certificate, name string) (string, error) {
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	lq, err1 := quoted(strings.TrimSpace(string(leaf)))
	kq, err2 := quoted(strings.TrimSpace(string(cert.KeyPEM)))
	if err1 != nil || err2 != nil || len(leaf) == 0 {
		return "", errors.New("fortigate: the certificate or key isn't plain PEM")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return "", fmt.Errorf("fortigate: SSH: %w", explainConnect(err))
	}
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		return "", errors.New("fortigate: SSH: can't start a session")
	}
	defer s.Close()
	if err := s.RequestPty("vt100", 400, 512, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return "", errors.New("fortigate: SSH: no terminal")
	}
	w, err := s.StdinPipe()
	if err != nil {
		return "", errors.New("fortigate: SSH: can't open the CLI")
	}
	r, err := s.StdoutPipe()
	if err != nil || s.Shell() != nil {
		return "", errors.New("fortigate: SSH: can't open the CLI")
	}
	c := &fortiCLI{r: bufio.NewReader(r), w: w, password: d.cfg.SSH.Password}
	if _, p, err := c.wait(false); err != nil || p.mode != "" {
		if !errors.Is(err, errBanner) {
			err = errors.Join(safeCause(err), devmsg.Own("initial prompt not confirmed"))
		}
		return "", devmsg.Upload("fortigate: SSH: no top-level FortiOS CLI prompt", err)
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
		err := c.do(ctx, st.stmt, st.step, st.mode)
		if err == nil {
			continue
		}
		err = c.abortRefusedEdit(ctx, err, name, "local")
		// Only inside the entry, at the certificate or on saving it, can
		// "duplicate" be about the certificate; the entry must be left
		// without a trace, at the top.
		var refused cliRefusal
		within := st.stmt == "next" || strings.HasPrefix(st.stmt, "set certificate ")
		if !within || c.mode != "" || errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.As(err, &refused) || refused.code != errCAExists {
			return "", fmt.Errorf("fortigate: import over SSH: %w", err)
		}
		// FortiOS stores a certificate once. This one is there already, for
		// example from a run that stopped after the import: go on with it.
		stored, listErr := c.storedAs(ctx, leaf)
		if listErr != nil {
			return "", fmt.Errorf("fortigate: import over SSH: %w", errors.Join(err, listErr))
		}
		name = stored
		break
	}
	if err := d.importCAsSSH(ctx, c, chain); err != nil {
		return "", fmt.Errorf("fortigate: imported %s but could not import its intermediate CA certificates: %w", name, err)
	}
	published := false
	if d.cfg.AdminGUI {
		for _, st := range []struct{ stmt, step, mode string }{
			{"config system global", "open system global", "global"},
			{`set admin-server-cert "` + name + `"`, "set admin-server-cert", "global"},
			{"end", "apply system global", ""},
		} {
			if err := c.do(ctx, st.stmt, st.step, st.mode); err != nil {
				if errors.As(err, new(passwordNeeded)) {
					return "", err // a wrapper would hide which setting is missing
				}
				// set was acknowledged; an incomplete end is not proof
				// that the binding remained unchanged.
				if st.stmt == "end" && !errors.Is(err, certpush.ErrOutcomeUnknown) {
					err = unknownMutation("fortigate: admin GUI setting was acknowledged but end was not confirmed", err)
				}
				return "", fmt.Errorf("fortigate: imported %s but could not set it for the admin GUI: %w", name, err)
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
				return "", fmt.Errorf("fortigate: imported %s but could not set it for SSL VPN: %w", name, err)
			}
		}
	}

	_, _ = io.WriteString(w, "exit\r")
	return name, nil
}

var (
	editLine = regexp.MustCompile(`^edit "([^"]+)"$`)
	// safeName is an entry's name that can go into a statement as it is.
	safeName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,35}$`)
)

// storedAs finds the one local certificate entry that holds leaf and a
// private key. The whole listing has to read as entries, each with its end:
// certpush switches to an entry only when nothing about it is open. The
// listing holds the encrypted keys, so nothing of it goes into an error. Its
// shape: https://community.fortinet.com/fortigate-3/technical-tip-how-to-export-ssl-certificate-from-one-fortigate-then-import-to-another-fortigate-163356
func (c *fortiCLI) storedAs(ctx context.Context, leaf []byte) (string, error) {
	out, err := c.ask(ctx, "show vpn certificate local", "list the local certificates", "")
	if err != nil {
		// Only a listing failed: nothing was changed by this run.
		return "", errors.Join(devmsg.Own("FortiOS already stores this certificate, but its entries couldn't be listed"), ctx.Err())
	}
	if name := storedEntry(out, leaf); name != "" {
		return name, nil
	}
	return "", devmsg.Own("FortiOS already stores this certificate, but certpush didn't find exactly one entry with it and its key; delete it on the FortiGate or renew the certificate")
}

// onlyPEM is the type of the PEM block that s consists of, or "" when s
// holds anything before, after or instead of one block.
func onlyPEM(s string) string {
	s = strings.TrimSpace(s)
	b, rest := pem.Decode([]byte(s))
	if b == nil || len(bytes.TrimSpace(rest)) > 0 || !strings.HasPrefix(s, "-----BEGIN "+b.Type+"-----") || strings.Count(s, "-----BEGIN ") != 1 {
		return ""
	}
	return b.Type
}

// storedEntry reads "show vpn certificate local" and returns the name of
// the one entry with leaf and a private key, or "" when there is none, more
// than one, or anything in the listing doesn't read as expected.
func storedEntry(listing string, leaf []byte) string {
	want, _ := pem.Decode(leaf)
	if want == nil {
		return ""
	}
	var found []string
	var name, field, value string // the open entry, and the open quoted value
	var fields map[string]string
	seen := map[string]bool{}
	state := "before"
	for _, line := range strings.FieldsFunc(listing, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(strings.Replace(line, morePrompt, "", 1))
		if field != "" {
			part, done := strings.CutSuffix(line, "\"")
			if strings.Contains(part, "\"") {
				return ""
			}
			value += part + "\n"
			if done {
				fields[field], field = value, ""
			}
			continue
		}
		switch edit := editLine.FindStringSubmatch(line); {
		case line == "":
		case state == "before":
			// The command itself comes back first.
			if line == "config vpn certificate local" {
				state = "table"
			}
		case state == "after":
			return ""
		case line == "end" && name == "":
			state = "after"
		case edit != nil && name == "":
			if name = edit[1]; seen[name] {
				return ""
			}
			seen[name], fields = true, map[string]string{}
		case line == "next" && name != "":
			cert, _ := pem.Decode([]byte(fields["certificate"]))
			if cert != nil && bytes.Equal(cert.Bytes, want.Bytes) {
				if onlyPEM(fields["certificate"]) != "CERTIFICATE" ||
					!strings.HasSuffix(onlyPEM(fields["private-key"]), "PRIVATE KEY") || !safeName.MatchString(name) {
					return ""
				}
				found = append(found, name)
			}
			name = ""
		case name != "" && strings.HasPrefix(line, "set "):
			k, v, _ := strings.Cut(strings.TrimPrefix(line, "set "), " ")
			if _, twice := fields[k]; twice || k == "" {
				return ""
			}
			fields[k] = v
			if v, quoted := strings.CutPrefix(v, "\""); quoted {
				if v, done := strings.CutSuffix(v, "\""); done && !strings.Contains(v, "\"") {
					fields[k] = v
				} else {
					field, value = k, v+"\n"
				}
			}
		default:
			return ""
		}
	}
	if state != "after" || len(found) != 1 {
		return ""
	}
	return found[0]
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
				if e := c.do(ctx, "abort", "abort duplicate CA edit", "ca", ""); e != nil {
					return unknownMutation("fortigate: duplicate CA edit cleanup not confirmed", errors.Join(err, e))
				}
			}
			if c.mode == "" {
				continue
			}
		}
		if err := c.do(ctx, "end", "close the CA certificates", ""); err != nil {
			return err
		}
	}
}
