package fakedev

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// The SSH fakes' fixed login.
const (
	sshUser     = "admin"
	sshPassword = "certpush-fake"
	ciscoEnable = "certpush-fake-enable"
)

// errDrop closes the SSH connection instead of answering.
var errDrop = errors.New("drop")

// errKilled says that a signal ended a command.
var errKilled = errors.New("killed")

// shell is one interactive session on a fake with a command line.
type shell interface {
	// line answers one line; errDrop closes the connection.
	line(string) (string, error)
	prompt() string
}

// serveShell runs an SSH server whose sessions are shells, until the fake is
// closed, and returns its address.
func (e *Fake) serveShell(newShell func() shell) (string, error) {
	return e.serveSSH(sshUser, newShell, nil)
}

// execer runs one command that came over SSH and returns what it printed and
// its exit status; errDrop closes the connection instead of answering, and
// errKilled says that a signal ended the command.
type execer func(cmd string, stdin []byte) (out []byte, status uint32, err error)

// serveSSH is serveShell for a user of any name, and for commands.
func (e *Fake) serveSSH(user string, newShell func() shell, run execer) (string, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return "", err
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == user && string(p) == sshPassword && !e.flt.on("login") {
			return nil, nil
		}
		return nil, errors.New("login refused")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	open := &conns{}
	e.closers = append(e.closers, ln.Close, open.close)
	e.hostKey = ln.Addr().String() + " " + string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			if !open.add(nc) {
				return
			}
			go func() {
				defer open.done(nc)
				conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					if nch.ChannelType() != "session" {
						_ = nch.Reject(ssh.UnknownChannelType, "")
						continue
					}
					ch, creqs, err := nch.Accept()
					if err != nil {
						return
					}
					open.active.Add(1)
					go func() {
						defer open.active.Done()
						for r := range creqs {
							var command struct{ Line string }
							isExec := run != nil && r.Type == "exec" && ssh.Unmarshal(r.Payload, &command) == nil
							isShell := newShell != nil && r.Type == "shell"
							_ = r.Reply(isExec || isShell || newShell != nil && r.Type == "pty-req", nil)
							if isExec {
								open.active.Add(1)
								go func() {
									defer open.active.Done()
									defer ch.Close()
									if runExec(ch, command.Line, run) == errDrop {
										conn.Close()
									}
								}()
							}
							if isShell {
								open.active.Add(1)
								go func() {
									defer open.active.Done()
									defer ch.Close()
									if e.runShell(ch, newShell()) == errDrop {
										conn.Close()
									}
								}()
							}
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String(), nil
}

// runExec runs one command, like a real server also when its client has gone
// away in the meantime. Input that was cut off isn't run. Of more than
// shellBytes it reads one byte more, and run refuses it.
func runExec(ch ssh.Channel, cmd string, run execer) error {
	stdin, err := io.ReadAll(io.LimitReader(ch, shellBytes+1))
	if err != nil {
		return err
	}
	out, status, err := run(cmd, stdin)
	if err == errKilled {
		// https://www.rfc-editor.org/rfc/rfc4254#section-6.10
		_, err = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
			Signal string
			Core   bool
			Text   string
			Lang   string
		}{"TERM", false, "fake: killed", ""}))
		return err
	}
	if err != nil {
		return err
	}
	_, _ = ch.Write(out)
	_, err = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
	return err
}

func (e *Fake) runShell(rw io.ReadWriter, s shell) error {
	fmt.Fprint(rw, "\r\n"+s.prompt())
	in := bufio.NewReader(rw)
	for {
		l, err := readLine(in)
		if err != nil {
			return err
		}
		out, err := s.line(l)
		if err != nil {
			return err
		}
		p := s.prompt()
		if out == "" && p == "" {
			continue // more input to come
		}
		fmt.Fprint(rw, "\r\n"+strings.ReplaceAll(out, "\n", "\r\n")+"\r\n"+p)
	}
}

// endOfInput is ctrl-D, which ends a line of its own.
const endOfInput = "\x04"

// readLine reads up to a CR (what Enter sends on a terminal), an LF, or
// ctrl-D, which comes back as endOfInput.
func readLine(in *bufio.Reader) (string, error) {
	var l []byte
	for {
		c, err := in.ReadByte()
		if err != nil {
			return "", err
		}
		switch c {
		case '\r', '\n':
			return string(l), nil
		case endOfInput[0]:
			if len(l) > 0 {
				return string(l), in.UnreadByte()
			}
			return endOfInput, nil
		}
		l = append(l, c)
	}
}

// ciscoState is what the ASA and IOS XE fakes both have: trustpoints with a
// certificate and the key pairs they came with.
type ciscoState struct {
	e *Fake

	mu     sync.Mutex
	points map[string]*tls.Certificate // nil until a certificate is imported
	keys   map[string]string           // key pair name -> type
	saves  int
}

func (c *ciscoState) names() []string {
	var out []string
	for n := range c.points {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// importPKCS12 fills a trustpoint from pasted base64 text.
func (c *ciscoState) importPKCS12(name, pass string, lines []string, ecdsaName string) string {
	der, err := base64.StdEncoding.DecodeString(strings.Join(lines, ""))
	if err != nil {
		return "not base64"
	}
	pair, why := readPKCS12(der, pass)
	if why != "" {
		return why
	}
	if c.e.flt.on("import") {
		return "refused by the import fault"
	}
	c.points[name] = &pair
	c.keys[name] = "rsa"
	if _, ok := pair.PrivateKey.(*ecdsa.PrivateKey); ok {
		c.keys[name] = ecdsaName
	}
	return ""
}

// showCert is the part of a certificate listing certpush reads: a line that
// says "Certificate" for the device's own.
func (c *ciscoState) showCert(name string) string {
	if c.points[name] == nil {
		return ""
	}
	return "Certificate\n  fake: one with its key\nCA Certificate\n  fake: its issuer"
}

func (c *ciscoState) showKeys(typ string) string {
	var b strings.Builder
	for _, n := range sortedNames(c.keys) {
		if c.keys[n] == typ {
			fmt.Fprintf(&b, "Key name: %s\n", n)
		}
	}
	return b.String()
}

func sortedNames(m map[string]string) []string {
	var out []string
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// redactPKCS12 hides the passphrase of an import command in the log.
func redactPKCS12(l string) string {
	if i := strings.Index(l, " pkcs12 "); i > 0 {
		return l[:i] + " pkcs12 ..."
	}
	return l
}
