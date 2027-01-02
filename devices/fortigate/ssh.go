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
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/asn1"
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
var cliFailure = regexp.MustCompile(`(?i)command[^a-z0-9]*fail|return[^a-z0-9]*code`)

// returnCode is the code on that line: 1 or a negative one, as that table has
// them. Words can follow it.
var returnCode = regexp.MustCompile(`(?i)^(?:Command fail(?:ed)?\.?[[:space:]]*)?Return code (1|-[1-9][0-9]{0,4})(?:[[:space:].,:;(][^0-9]*)?$`)

// noCode is such a line that leaves the code to another one.
var noCode = regexp.MustCompile(`(?i)^Command fail(?:ed)?\.?$`)

// parseError is the line that explains a refusal in those examples. Without
// the code it says nothing certain.
var parseError = regexp.MustCompile(`(?i)parse[^a-z0-9]*error`)

// unknownAction is any line that speaks of one, and notACommand the answer to a word that this administrator can't use, or
// that this FortiOS doesn't have: nothing was run.
var (
	unknownAction = regexp.MustCompile(`(?i)unknown[^a-z0-9]*action`)
	notACommand   = regexp.MustCompile(`(?i)^Unknown action(?: [0-9]+)?$`)
)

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
	var failureText, unknown, other, explained, odd bool
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", "\n"), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "> "))
		if line == "" || sent[line] {
			continue
		}
		if unknownAction.MatchString(line) {
			unknown = true
			odd = odd || !notACommand.MatchString(line)
		}
		switch code := returnCode.FindStringSubmatch(line); {
		case cliFailure.MatchString(line):
			failureText = true
			// Each has to read as a refusal, and once.
			odd = odd || code == nil && !noCode.MatchString(line) || len(cliFailure.FindAllString(strings.ToLower(line), -1)) > 2
		case !unknownAction.MatchString(line):
			other = true
			explained = explained || parseError.MatchString(line)
		}
		if m := returnCode.FindStringSubmatch(line); m != nil {
			n, err := strconv.Atoi(m[1])
			if err != nil {
				return "", unknownMutation(step+": malformed CLI refusal code", nil)
			}
			codes = append(codes, n)
		}
	}
	if odd || explained && !failureText {
		return "", unknownMutation(step+": the FortiOS CLI's answer can't be read as a refusal", nil)
	}
	if failureText {
		duplicateCA := stmt == "next" && slices.Equal(want, []string{"ca"}) && len(codes) == 1 && codes[0] == errCAExists
		stayed := shownAs(p.mode, before)
		if unknown || len(codes) != 1 || !stayed && !(duplicateCA && p.mode == "ca") {
			return "", unknownMutation(step+": CLI refusal or mode not confirmed", nil)
		}
		if !stayed {
			c.mode = "ca"
		}
		return "", cliRefusal{step: step, code: codes[0]}
	}
	if unknown {
		// "config" only opens a table, so a prompt that stays at the top
		// means that nothing has changed. Nothing else is taken from it.
		if !other && before == "" && p.mode == "" && strings.HasPrefix(stmt, "config ") {
			return "", cliRefusal{step: step, noRight: true}
		}
		return "", unknownMutation(step+": the FortiOS CLI doesn't know the command", nil)
	}
	i := slices.IndexFunc(want, func(mode string) bool { return shownAs(p.mode, mode) })
	if i < 0 {
		return "", unknownMutation(step+": unexpected CLI mode", nil)
	}
	c.mode = want[i]
	return out, nil
}

type cliRefusal struct {
	step    string
	code    int
	noRight bool // the command isn't there for this administrator
}

func (e cliRefusal) Error() string {
	if e.noRight {
		return e.step + ": this administrator can't use the command; its profile needs the CLI (cli-config and cli-show) and read-write access to VPN and system settings"
	}
	why := ""
	if e.code == -4 {
		why = ": no more entries fit; delete old ones, or set CERTPUSH_FORTIGATE_CLEANUP"
	}
	return fmt.Sprintf("%s: FortiOS refused it (return code %d%s)", e.step, e.code, why)
}
func (e cliRefusal) SafeError() string { return e.Error() }
func (e cliRefusal) DeviceRefused()    {}
func (e cliRefusal) VendorCode() string {
	if e.noRight {
		return ""
	}
	return strconv.Itoa(e.code)
}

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
	if err := d.bindSSH(ctx, c, name); err != nil {
		return "", err
	}

	_, _ = io.WriteString(w, "exit\r")
	return name, nil
}

// Match the REST publication order: finish SSL VPN before changing the
// admin GUI. Never continue to the next binding after an unconfirmed step.
func (d *Device) bindSSH(ctx context.Context, c *fortiCLI, name string) error {
	vpnPublished := false
	if d.cfg.SSLVPN {
		for _, st := range []struct{ stmt, step, mode string }{
			{"config vpn ssl settings", "open SSL VPN settings", "settings"},
			{`set servercert "` + name + `"`, "set servercert", "settings"},
			{"end", "apply SSL VPN settings", ""},
		} {
			if err := c.do(ctx, st.stmt, st.step, st.mode); err != nil {
				// set was acknowledged; an incomplete end is not proof
				// that the binding remained unchanged.
				if st.stmt == "end" && !errors.Is(err, certpush.ErrOutcomeUnknown) {
					err = unknownMutation("fortigate: SSL VPN setting was acknowledged but end was not confirmed", err)
				}
				return fmt.Errorf("fortigate: imported %s but could not set it for SSL VPN: %w", name, err)
			}
		}
		vpnPublished = true
	}
	if d.cfg.AdminGUI {
		for _, st := range []struct{ stmt, step, mode string }{
			{"config system global", "open system global", "global"},
			{`set admin-server-cert "` + name + `"`, "set admin-server-cert", "global"},
			{"end", "apply system global", ""},
		} {
			if err := c.do(ctx, st.stmt, st.step, st.mode); err != nil {
				if errors.As(err, new(passwordNeeded)) {
					return err // a wrapper would hide which setting is missing
				}
				if !errors.Is(err, certpush.ErrOutcomeUnknown) {
					if vpnPublished {
						err = partialBinding("fortigate: admin GUI binding not confirmed", err)
					} else if st.stmt == "end" {
						err = unknownMutation("fortigate: admin GUI setting was acknowledged but end was not confirmed", err)
					}
				}
				return fmt.Errorf("fortigate: imported %s but could not set it for the admin GUI: %w", name, err)
			}
		}
	}
	return nil
}

var (
	editLine  = regexp.MustCompile(`^edit "([^"]+)"$`)
	fieldName = regexp.MustCompile(`^[a-z0-9-]+$`)
	// safeName is an entry's name that can go into a statement as it is.
	safeName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,35}$`)
)

// storedAs finds the one local certificate entry that holds leaf and a
// private key. The whole listing has to read as entries, each with its end:
// certpush switches to an entry only when nothing about it is open. The
// listing holds the encrypted keys, so nothing of it goes into an error. Its
// shape: https://community.fortinet.com/fortigate-3/technical-tip-how-to-export-ssl-certificate-from-one-fortigate-then-import-to-another-fortigate-163356
// "show" prints only what differs from the defaults; "show
// full-configuration" prints every setting, so no entry can hide a second one.
func (c *fortiCLI) storedAs(ctx context.Context, leaf []byte) (string, error) {
	out, err := c.ask(ctx, "show full-configuration vpn certificate local", "list the local certificates", "")
	if err != nil {
		// Only a listing failed: nothing was changed by this run.
		return "", errors.Join(devmsg.Own("FortiOS already stores this certificate, but its entries couldn't be listed"), ctx.Err())
	}
	if name := storedEntry(out, leaf); name != "" {
		return name, nil
	}
	return "", devmsg.Own("FortiOS already stores this certificate, but certpush didn't find exactly one entry with it and its key; delete it on the FortiGate or renew the certificate")
}

// hasCA reports whether FortiOS lists exactly one CA entry with ca. Anything
// that doesn't read as a whole listing is a no.
func (c *fortiCLI) hasCA(ctx context.Context, ca []byte) bool {
	out, err := c.ask(ctx, "show full-configuration vpn certificate ca", "list the CA certificates", "")
	return err == nil && entryWith(out, "ca", "ca", "", ca) != ""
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

// passwordCipher is the password-based encryption of RFC 8018 (PKCS #5) or RFC
// 7292 (PKCS #12), by its object identifier.
var passwordCipher = regexp.MustCompile(`^1\.2\.840\.113549\.1\.(?:5|12\.1)\.[0-9]+$`)

var dekInfo = regexp.MustCompile(`^[A-Z0-9-]+,(?:[0-9A-Fa-f]{2}){8,16}$`)

// oneSequence reports whether der is one whole ASN.1 sequence, as each
// certificate is.
func oneSequence(der []byte) bool {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(der, &v)
	return err == nil && len(rest) == 0 && v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSequence && len(v.Bytes) > 0
}

// holdsKey reports whether s is the key of cert as far as it can be seen:
// FortiOS shows an encrypted one, of which only the form can be checked, so
// that FortiOS takes it and that it is served is what proves the pair. One
// that isn't encrypted has to belong to cert.
func holdsKey(s string, cert *pem.Block) bool {
	kind := onlyPEM(s)
	if !strings.HasSuffix(kind, "PRIVATE KEY") {
		return false
	}
	b, _ := pem.Decode([]byte(strings.TrimSpace(s)))
	if b.Headers["Proc-Type"] == "4,ENCRYPTED" {
		// RFC 1421: the cipher and its start value, then whole bytes.
		return dekInfo.MatchString(b.Headers["DEK-Info"]) && len(b.Bytes) > 0 && len(b.Bytes)%8 == 0
	}
	if kind == "ENCRYPTED PRIVATE KEY" {
		var info struct { // EncryptedPrivateKeyInfo, RFC 5208 section 6
			Algorithm pkix.AlgorithmIdentifier
			Data      []byte
		}
		rest, err := asn1.Unmarshal(b.Bytes, &info)
		return err == nil && len(rest) == 0 && len(info.Data) > 0 &&
			passwordCipher.MatchString(info.Algorithm.Algorithm.String()) && len(info.Algorithm.Parameters.FullBytes) > 0
	}
	_, err := tls.X509KeyPair(pem.EncodeToMemory(cert), []byte(s))
	return err == nil
}

// storedEntry reads a listing of the local certificates and returns the name
// of the one entry with leaf and a private key, or "" when there is none,
// more than one, or anything in the listing doesn't read as expected.
func storedEntry(listing string, leaf []byte) string {
	return entryWith(listing, "local", "certificate", "private-key", leaf)
}

// entryWith is storedEntry for any table of certificates: certField is the
// field with the certificate, and keyField the one that must hold a key, if
// any.
func entryWith(listing, table, certField, keyField string, wanted []byte) string {
	want, _ := pem.Decode(wanted)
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
			if line == "config vpn certificate "+table {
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
			// An entry may say that it has no certificate yet. One that
			// says nothing, or nothing readable, could hide a match.
			v, said := fields[certField]
			if said && v == "" {
				name = ""
				continue
			}
			cert, _ := pem.Decode([]byte(v))
			if cert == nil || onlyPEM(v) != "CERTIFICATE" || !oneSequence(cert.Bytes) {
				return ""
			}
			if bytes.Equal(cert.Bytes, want.Bytes) {
				if keyField != "" && !holdsKey(fields[keyField], cert) || !safeName.MatchString(name) {
					return ""
				}
				found = append(found, name)
			}
			name = ""
		case name != "" && strings.HasPrefix(line, "unset "):
			k := strings.TrimPrefix(line, "unset ")
			if _, twice := fields[k]; twice || !fieldName.MatchString(k) {
				return ""
			}
			fields[k] = ""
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
// already there (return code -328, as in the REST API), also under a name
// that somebody else gave it, is fine.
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
		there := false
		for _, st := range []struct{ stmt, step, mode string }{
			{"config vpn certificate ca", "open the CA certificates", "ca"},
			{`edit "` + name + `"`, "add " + name, name},
			{"set ca " + q, "set the CA certificate " + name, name},
		} {
			if err := c.do(ctx, st.stmt, st.step, st.mode); err != nil {
				err = c.abortRefusedEdit(ctx, err, name, "ca")
				// The CA may be there under another name: look, whatever
				// the refusal says. The entry must be left without a
				// trace, at the top, for that.
				if strings.HasPrefix(st.stmt, "set ca ") && c.mode == "" && !errors.Is(err, certpush.ErrOutcomeUnknown) && errors.As(err, new(cliRefusal)) && c.hasCA(ctx, pem.EncodeToMemory(b)) {
					there = true
					break
				}
				return err
			}
		}
		if there {
			continue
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
