package fortigate

// The SSH path: FortiOS's own CLI, for when its REST import refuses the
// certificate. On a FortiGate VM 7.6.9 with an evaluation licence in CI,
// POST /api/v2/monitor/vpn-certificate/local/import answered error -327
// for every body tried (PEM or base64, PKCS #1 or #8, RSA or ECDSA, any
// scope), while the same certificate and key went in with
// "config vpn certificate local" on the CLI. Whether -327 comes from the
// evaluation licence or happens on every FortiGate isn't known.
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
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
)

// promptLine is a FortiOS CLI prompt: "FGT01 # " at the top, or
// "FGT01 (local) # " inside a config or edit block (the shape in Fortinet's
// "Upload certificate using PEM format" tip).
var promptLine = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]* (\([^()\r\n]*\) )?# $`)

// adminPasswordPrompt is FortiOS asking an administrator to type their
// password again before some changes (Fortinet's troubleshooting tip on
// changing the admin password through the CLI:
// https://community.fortinet.com/fortigate-3/troubleshooting-tip-issue-with-changing-the-admin-password-through-cli-203775).
const adminPasswordPrompt = "Please enter current administrator password:"

// cliFailure is how FortiOS reports a command it didn't take, for example
// "Command parse error before 'test'" followed by "Command fail. Return
// code -61" (FortiOS administration guide, CLI error codes:
// https://docs.fortinet.com/document/fortigate/7.6.7/administration-guide/257686/cli-error-codes).
var cliFailure = regexp.MustCompile(`(?i)command fail|return code`)

var returnCode = regexp.MustCompile(`Return code (-?[0-9]+)`)

type fortiCLI struct {
	r        *bufio.Reader
	w        io.Writer
	password string
}

// wait reads until a prompt, answering FortiOS's request for the
// administrator password with the SSH password when there is one.
func (c *fortiCLI) wait() (string, error) {
	const max = 256 << 10
	var out bytes.Buffer
	lineStart := 0
	for out.Len() < max {
		b, err := c.r.ReadByte()
		if err != nil {
			return "", err
		}
		out.WriteByte(b)
		if b == '\n' || b == '\r' {
			lineStart = out.Len()
			continue
		}
		line := out.Bytes()[lineStart:]
		if b == ' ' && promptLine.Match(line) {
			return string(out.Bytes()[:lineStart]), nil
		}
		if b == ':' && bytes.HasSuffix(line, []byte(adminPasswordPrompt)) {
			if c.password == "" {
				return "", errors.New("FortiOS asked for the administrator password; set CERTPUSH_FORTIGATE_SSH_PASSWORD")
			}
			if _, err := io.WriteString(c.w, c.password+"\r"); err != nil {
				return "", err
			}
			lineStart = out.Len()
		}
	}
	return "", errors.New("FortiOS's answer was too long")
}

// do sends one CLI statement (a value may span lines inside its quotes) and
// returns an error naming step if FortiOS reports a failure. FortiOS's own
// text is never passed on: it can echo the private key.
func (c *fortiCLI) do(stmt, step string, allow ...string) error {
	if _, err := io.WriteString(c.w, stmt+"\r"); err != nil {
		return fmt.Errorf("%s: SSH write failed", step)
	}
	out, err := c.wait()
	if err != nil {
		if strings.Contains(err.Error(), "administrator password") {
			return fmt.Errorf("%s: %w", step, err)
		}
		return fmt.Errorf("%s: no answer from the FortiOS CLI", step)
	}
	sent := map[string]bool{}
	for _, l := range strings.Split(stmt, "\n") {
		sent[strings.TrimSpace(l)] = true
	}
	var rest []string
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r", "\n"), "\n") {
		// FortiOS echoes a value's later lines after a "> " prompt.
		if l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "> ")); l != "" && !sent[l] {
			rest = append(rest, l)
		}
	}
	answer := strings.Join(rest, "\n")
	if !cliFailure.MatchString(answer) {
		return nil
	}
	code := ""
	if m := returnCode.FindStringSubmatch(answer); m != nil {
		code = m[1]
		for _, a := range allow {
			if a == code {
				return nil
			}
		}
		return fmt.Errorf("%s: FortiOS refused it (return code %s)", step, code)
	}
	return fmt.Errorf("%s: FortiOS refused it", step)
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
	if _, err := c.wait(); err != nil {
		return errors.New("fortigate: SSH: no FortiOS CLI prompt")
	}
	steps := []struct{ stmt, step string }{
		{"config vpn certificate local", "open the local certificates"},
		{`edit "` + name + `"`, "add " + name},
		{"set private-key " + kq, "set the private key of " + name},
		{"set certificate " + lq, "set the certificate of " + name},
		{"next", "save " + name},
		{"end", "close the local certificates"},
	}
	for _, st := range steps {
		if err := c.do(st.stmt, st.step); err != nil {
			_ = c.do("abort", "abort")
			_ = c.do("end", "end")
			return fmt.Errorf("fortigate: import over SSH: %w", err)
		}
	}
	if err := d.importCAsSSH(c, chain); err != nil {
		return fmt.Errorf("fortigate: imported %s but could not import its intermediate CA certificates: %w", name, err)
	}
	if d.cfg.AdminGUI {
		for _, st := range []struct{ stmt, step string }{
			{"config system global", "open system global"},
			{`set admin-server-cert "` + name + `"`, "set admin-server-cert"},
			{"end", "apply system global"},
		} {
			if err := c.do(st.stmt, st.step); err != nil {
				return fmt.Errorf("fortigate: imported %s but could not set it for the admin GUI: %w", name, err)
			}
		}
	}
	if d.cfg.SSLVPN {
		for _, st := range []struct{ stmt, step string }{
			{"config vpn ssl settings", "open SSL VPN settings"},
			{`set servercert "` + name + `"`, "set servercert"},
			{"end", "apply SSL VPN settings"},
		} {
			if err := c.do(st.stmt, st.step); err != nil {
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
func (d *Device) importCAsSSH(c *fortiCLI, chain []byte) error {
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
		// Only saving the entry may answer -328 (the CA is already in the
		// store, as with the REST API); every other step must succeed.
		for _, st := range []struct{ stmt, step string }{
			{"config vpn certificate ca", "open the CA certificates"},
			{`edit "` + name + `"`, "add " + name},
			{"set ca " + q, "set the CA certificate " + name},
		} {
			if err := c.do(st.stmt, st.step); err != nil {
				_ = c.do("abort", "abort")
				_ = c.do("end", "end")
				return err
			}
		}
		if err := c.do("next", "save "+name, fmt.Sprint(errCAExists)); err != nil {
			_ = c.do("abort", "abort")
			_ = c.do("end", "end")
			return err
		}
		if err := c.do("end", "close the CA certificates"); err != nil {
			return err
		}
	}
}
