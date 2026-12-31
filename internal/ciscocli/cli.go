// Package ciscocli holds the pieces the Cisco SSH providers (ciscoasa,
// ciscoiosxe) share: a driver for the interactive Cisco CLI over SSH, a
// legacy-compatible PKCS #12 encoder, certificate preparation and a reader
// for "show running-config" output.
//
// It is not a provider and is not in the registry.
package ciscocli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush/internal/devmsg"
)

// promptRE matches a Cisco CLI prompt at the end of the output: a host name
// (ASA failover adds "/pri/act"), an optional mode such as "(config)" or
// "(ca-trustpoint)", then "#" (privileged) or ">" (user EXEC).
var promptRE = regexp.MustCompile(`(?:^|[\r\n])([A-Za-z0-9][A-Za-z0-9._/-]*(?:\([A-Za-z0-9._-]+\))?)([#>]) ?$`)

// pasteRE matches the line ASA and IOS print before they take pasted input:
// it ends by asking for "quit" on a line by itself, sometimes with a full
// stop or a colon after it.
var pasteRE = regexp.MustCompile(`"quit" on a line by itself[.:]?\s*$`)

// confirmRE matches a question that ends in "[yes/no]:", which the device
// asks before it replaces something.
var confirmRE = regexp.MustCompile(`\[yes/no\]:?\s*$`)

// defaultRE matches a question with a default answer in brackets, such as
// "Source filename [cert.pfx]? ".
var defaultRE = regexp.MustCompile(`\[[^\]\r\n]*\]\?\s*$`)

// passwordRE matches the enable password question.
var passwordRE = regexp.MustCompile(`(?i)password:\s*$`)

// errorPrefixes start the error lines the ASA and IOS CLIs print.
var errorPrefixes = []string{"ERROR:", "% Invalid", "% Incomplete", "% Ambiguous", "% Unknown command",
	"% Unrecognized", "% Error", "%Error", "% Failed", "% Bad ", "Invalid input detected", "% Key pair import failed"}

// ErrCLI marks an error the device printed.
var ErrCLI = errors.New("device reported an error")

// deviceError is a command the device refused, with the line it wrote.
// Its SafeError leaves that line out, for devmsg.Upload.
type deviceError struct{ cmd, own, said string }

func (e *deviceError) Error() string { return e.SafeError() + ": " + devmsg.Short(e.said) }

func (e *deviceError) SafeError() string {
	if e.own != "" {
		return e.cmd + ": " + e.own
	}
	return ErrCLI.Error() + ": " + e.cmd
}

// Unwrap gives ErrCLI for a refused command, so errors.Is still finds it.
func (e *deviceError) Unwrap() error {
	if e.own != "" {
		return nil
	}
	return ErrCLI
}

// Session is an interactive CLI session with privileged EXEC access.
type Session struct {
	s       *ssh.Session
	w       io.WriteCloser
	r       *bufio.Reader
	Timeout time.Duration
	// Prompt is the last prompt seen, for example "asa(config)#".
	Prompt string
	// secrets are replaced with "***" in returned errors and output.
	secrets []string
	// unusable prevents further commands after losing stream synchronization.
	unusable bool
}

// Secret registers a value, such as a one-time PKCS #12 passphrase, that a
// command carries: errors and output returned afterwards show "***" in its
// place. The command itself is still sent as given.
func (c *Session) Secret(v string) {
	if v != "" {
		c.secrets = append(c.secrets, v)
	}
}

// redact replaces the registered secrets in s with "***".
func (c *Session) redact(s string) string {
	for _, v := range c.secrets {
		s = strings.ReplaceAll(s, v, "***")
	}
	return s
}

// Open starts a shell with a terminal (the ASA has no exec channel and the
// IOS configuration mode needs one) and waits for the first prompt. When the
// account lands in user EXEC (">"), it sends "enable" and enablePassword.
func Open(client *ssh.Client, enablePassword string, timeout time.Duration) (*Session, error) {
	s, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	if err := s.RequestPty("vt100", 500, 512, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		s.Close()
		return nil, err
	}
	w, err := s.StdinPipe()
	if err != nil {
		s.Close()
		return nil, err
	}
	out, err := s.StdoutPipe()
	if err != nil {
		s.Close()
		return nil, err
	}
	if err := s.Shell(); err != nil {
		s.Close()
		return nil, err
	}
	sess := &Session{s: s, w: w, r: bufio.NewReader(out), Timeout: timeout}
	if _, err := sess.read(promptRE); err != nil {
		s.Close()
		return nil, fmt.Errorf("waiting for the CLI prompt: %w", err)
	}
	if strings.HasSuffix(sess.Prompt, ">") {
		if enablePassword == "" {
			s.Close()
			return nil, fmt.Errorf("the account logs in to user EXEC (%q): set the enable password, or give the account privilege 15", sess.Prompt)
		}
		if err := sess.write("enable"); err != nil {
			s.Close()
			return nil, err
		}
		out, err := sess.readAny(passwordRE, promptRE)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("enable: %w", err)
		}
		if passwordRE.MatchString(out) {
			if err := sess.write(enablePassword); err != nil {
				s.Close()
				return nil, err
			}
			if _, err := sess.read(promptRE); err != nil {
				s.Close()
				return nil, fmt.Errorf("enable: %w", err)
			}
		}
		if !strings.HasSuffix(sess.Prompt, "#") {
			s.Close()
			return nil, fmt.Errorf("enable failed: still at %q", sess.Prompt)
		}
	}
	return sess, nil
}

// Close ends the session.
func (c *Session) Close() error {
	c.unusable = true
	return c.s.Close()
}

// enter ends a line. A lone "\n" is what netmiko, the widely used Cisco
// SSH library, sends to IOS and the ASA over SSH; "\r\n" can count as two
// key presses on a terminal line and leave an extra prompt behind, which
// would shift every later command's output by one.
const enter = "\n"

func (c *Session) write(line string) error {
	return c.writeRaw(line + enter)
}

func (c *Session) writeRaw(value string) error {
	if c.unusable {
		return net.ErrClosed
	}
	n, err := io.WriteString(c.w, value)
	if err == nil && n != len(value) {
		err = io.ErrShortWrite
	}
	if err != nil {
		_ = c.Close()
	}
	return err
}

// read reads until re matches the end of the output.
func (c *Session) read(re *regexp.Regexp) (string, error) {
	return c.readAny(re)
}

// readAny reads until one of res matches the end of the output, and records
// the prompt when promptRE is the one that matched.
func (c *Session) readAny(res ...*regexp.Regexp) (string, error) {
	type result struct {
		out string
		err error
	}
	ch := make(chan result, 1)
	// The paste instruction can end in "itself" or "itself.", so while
	// waiting for it, check after those characters too.
	paste := false
	for _, re := range res {
		if re == pasteRE {
			paste = true
		}
	}
	go func() {
		var buf strings.Builder
		for {
			b, err := c.r.ReadByte()
			if err != nil {
				ch <- result{buf.String(), err}
				return
			}
			if b == '\x00' {
				continue
			}
			buf.WriteByte(b)
			// A match can only end on a prompt character, ':', '?' or a space.
			if b != '#' && b != '>' && b != ':' && b != ' ' && b != '?' && b != '\n' && !(paste && (b == '.' || b == 'f')) {
				continue
			}
			t := tail(buf.String())
			for _, re := range res {
				if re.MatchString(t) {
					ch <- result{buf.String(), nil}
					return
				}
			}
		}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			_ = c.Close()
			return r.out, r.err
		}
		if m := promptRE.FindStringSubmatch(r.out); m != nil {
			c.Prompt = m[1] + m[2]
		}
		return r.out, nil
	case <-time.After(c.Timeout):
		_ = c.Close()
		return "", fmt.Errorf("timed out after %s: %w", c.Timeout, context.DeadlineExceeded)
	}
}

// Run sends one command and returns its output without the echo and the
// prompt. A yes/no question is answered with confirm ("" answers "no", so a
// question nobody expected never goes ahead), and a question with a default
// in brackets is answered with Enter. Error lines become ErrCLI.
func (c *Session) Run(cmd, confirm string) (string, error) {
	if err := c.write(cmd); err != nil {
		return "", err
	}
	if cmd == "show running-config" || strings.HasPrefix(cmd, "show running-config ") {
		return c.readConfig(cmd)
	}
	return c.finish(cmd, confirm)
}

// Configuration output may contain arbitrary text. A read should not send
// answers to any questions, and it should end at the current prompt rather
// than any line shaped like another device's prompt.
func (c *Session) readConfig(cmd string) (string, error) {
	end := regexp.MustCompile(`(?:^|[\r\n])` + regexp.QuoteMeta(c.Prompt) + ` ?$`)
	out, err := c.read(end)
	if err != nil {
		return "", fmt.Errorf("%q: %w", c.redact(cmd), err)
	}
	text := c.redact(clean(out, cmd))
	if line := ErrorLine(text); line != "" {
		return "", &deviceError{cmd: fmt.Sprintf("%q", c.redact(cmd)), said: line}
	}
	return text, nil
}

func (c *Session) finish(cmd, confirm string) (string, error) {
	var all strings.Builder
	for i := 0; ; i++ {
		out, err := c.readAny(promptRE, confirmRE, defaultRE)
		all.WriteString(out)
		if err != nil {
			return c.redact(clean(all.String(), cmd)), fmt.Errorf("%q: %w", c.redact(cmd), err)
		}
		if i > 10 {
			_ = c.Close()
			return c.redact(clean(all.String(), cmd)), fmt.Errorf("%q: too many questions", c.redact(cmd))
		}
		switch {
		case confirmRE.MatchString(out):
			ans := confirm
			if ans == "" {
				ans = "no"
			}
			if err := c.write(ans); err != nil {
				return "", err
			}
			continue
		case defaultRE.MatchString(out) && !promptRE.MatchString(out):
			if err := c.write(""); err != nil {
				return "", err
			}
			continue
		}
		break
	}
	text := c.redact(clean(all.String(), cmd))
	if line := ErrorLine(text); line != "" {
		return text, &deviceError{cmd: fmt.Sprintf("%q", c.redact(cmd)), said: line}
	}
	return text, nil
}

// Paste sends a command that reads base64 from the terminal, waits for the
// "quit" instruction, sends the lines and "quit", and returns the output.
func (c *Session) Paste(cmd string, lines []string, confirm string) (string, error) {
	if err := c.write(cmd); err != nil {
		return "", err
	}
	out, err := c.readAny(pasteRE, promptRE)
	if err != nil {
		return "", fmt.Errorf("%q: %w", c.redact(cmd), err)
	}
	if !pasteRE.MatchString(out) {
		text := c.redact(clean(out, cmd))
		if line := ErrorLine(text); line != "" {
			return text, &deviceError{cmd: fmt.Sprintf("%q", c.redact(cmd)), said: line}
		}
		return text, &deviceError{cmd: fmt.Sprintf("%q", c.redact(cmd)), own: "the device did not ask for terminal input", said: strings.TrimSpace(text)}
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l + enter)
	}
	b.WriteString("quit" + enter)
	if err := c.writeRaw(b.String()); err != nil {
		return "", err
	}
	rest, err := c.finish("quit", confirm)
	return rest, err
}

// tail returns the last lines of the output, so that matching the end of a
// long "show running-config" stays cheap. Prompts and questions are short
// lines, so the tail starts at a line boundary.
func tail(s string) string {
	const n = 512
	if len(s) <= n {
		return s
	}
	t := s[len(s)-n:]
	if i := strings.IndexAny(t, "\r\n"); i >= 0 {
		return t[i:]
	}
	// One line longer than n: neither a prompt nor a question.
	return ""
}

// clean drops the echoed command, the trailing prompt and carriage returns.
func clean(out, cmd string) string {
	out = strings.ReplaceAll(out, "\r", "")
	if loc := promptRE.FindStringIndex(out); loc != nil && loc[1] == len(out) {
		out = out[:loc[0]]
	}
	out = strings.TrimLeft(out, "\n")
	out = strings.TrimPrefix(out, cmd)
	return strings.Trim(out, "\n")
}

// ErrorLine returns the first line that reports an error, or "".
func ErrorLine(out string) string {
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		for _, p := range errorPrefixes {
			if strings.HasPrefix(t, p) {
				return t
			}
		}
	}
	return ""
}
