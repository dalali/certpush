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
	"maps"
	"net"
	"regexp"
	"sort"
	"strconv"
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
	// refuse answers a line with an error, without doing it.
	refuse() string
}

// serveShell runs an SSH server whose sessions are shells, until the fake is
// closed, and returns its address.
func (e *Fake) serveShell(newShell func() shell) (string, error) {
	e.cli = true
	return e.serveSSH(sshUser, newShell, nil)
}

// execer runs one command that came over SSH and returns what it printed and
// its exit status; errDrop closes the connection instead of giving the status,
// after what there is of the output, and errKilled says that a signal ended the command.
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
	e.shells = append(e.shells, open)
	e.closers = append(e.closers, ln.Close, open.close)
	e.hostKey = ln.Addr().String() + " " + string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	go func() {
		for {
			tcp, err := ln.Accept()
			if err != nil {
				return
			}
			nc := &inbound{Conn: tcp}
			if !open.add(nc) {
				return
			}
			go func() {
				defer open.done(nc)
				// A client that left may have sent more than is done yet.
				var sessions sync.WaitGroup
				defer sessions.Wait()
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
					sessions.Add(1)
					go func() {
						defer sessions.Done()
						for r := range creqs {
							var command struct{ Line string }
							isExec := run != nil && r.Type == "exec" && ssh.Unmarshal(r.Payload, &command) == nil
							file, isCopy := "", false
							if r.Type == "exec" && e.scp != nil && ssh.Unmarshal(r.Payload, &command) == nil {
								file, isCopy = strings.CutPrefix(command.Line, "scp -t ")
							}
							isShell := newShell != nil && r.Type == "shell"
							_ = r.Reply(isExec || isCopy || isShell || newShell != nil && r.Type == "pty-req", nil)
							if isExec {
								sessions.Add(1)
								go func() {
									defer sessions.Done()
									defer ch.Close()
									if runExec(ch, command.Line, run) == errDrop {
										conn.Close()
									}
								}()
							}
							if isCopy {
								sessions.Add(1)
								go func() {
									defer sessions.Done()
									defer ch.Close()
									if e.scpSink(ch, file) == errDrop {
										conn.Close()
									}
								}()
							}
							if isShell {
								sessions.Add(1)
								go func() {
									defer sessions.Done()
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
	_, _ = ch.Write(out)
	if err != nil {
		return err
	}
	_, err = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
	return err
}

// scpTarget is what a file can be copied to: a file system and a plain name.
var scpTarget = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}:([A-Za-z0-9][A-Za-z0-9._-]{0,127})$`)

// scpSink receives one file, as "scp -t" does on the far side: it answers
// zero bytes for the command, the file's header line and the file itself. The
// file is kept, in memory, once all of it and the zero byte after it are there.
// Anything else than one file of this kind, of up to shellBytes, is refused and
// noted, like a command that the fake doesn't know.
func (e *Fake) scpSink(ch io.ReadWriter, file string) error {
	refuse := func(why string) error {
		_, _ = ch.Write([]byte("\x01fake: " + why + "\n"))
		if c, ok := ch.(ssh.Channel); ok {
			_, err := c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
			return err
		}
		return nil
	}
	miss := func(what string) error {
		e.miss(unsupported(what))
		return refuse("not supported")
	}
	target := scpTarget.FindStringSubmatch(file)
	if target == nil {
		return miss("a copy to another place than one plain file")
	}
	how := e.steps.next(func() string { return "scp" })
	switch how {
	case LostBefore:
		return errDrop
	case Refused, Thrown:
		return refuse("refused")
	}
	in := bufio.NewReader(ch)
	_, _ = ch.Write([]byte{0})
	header, err := in.ReadSlice('\n') // up to the 4 KB of its buffer
	if errors.Is(err, bufio.ErrBufferFull) {
		return miss("a copy with a header without an end")
	}
	if err != nil {
		return err
	}
	parts := scpHeader.FindSubmatch(header)
	if parts == nil || string(parts[2]) != target[1] && string(parts[2]) != file {
		return miss("a copy with another header than the one of this file")
	}
	size, err := strconv.Atoi(string(parts[1]))
	if err != nil || size > shellBytes {
		return miss("a copy beyond the limit")
	}
	_, _ = ch.Write([]byte{0})
	data := make([]byte, size+1) // and a zero byte
	if _, err := io.ReadFull(in, data); err != nil {
		return err
	}
	if data[size] != 0 {
		return miss("a copy without its end")
	}
	if err := e.scp(file, data[:size]); err != nil {
		return miss(err.Error())
	}
	switch how {
	case LostAfter:
		return errDrop
	case PowerCut, Restarted:
		e.cutPower()
		return errDrop
	case Strange, OtherWords:
		_, _ = ch.Write([]byte("?"))
		return errDrop
	}
	_, _ = ch.Write([]byte{0})
	if c, ok := ch.(ssh.Channel); ok {
		_, err = c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
	}
	return err
}

// scpHeader is the line before a file: its mode, size and name.
var scpHeader = regexp.MustCompile(`^C0[0-7]{3} ([0-9]{1,9}) ([^ \n]+)\n$`)

func (e *Fake) runShell(rw io.ReadWriter, s shell) error {
	fmt.Fprint(rw, "\r\n"+s.prompt())
	in := bufio.NewReader(rw)
	for {
		l, err := readLine(in)
		if err != nil {
			return err
		}
		// A line of a paste isn't a step, but the one that ends it is.
		var how StepFault
		if at := s.prompt(); at != "" || l == "quit" || l == endOfInput {
			how = e.steps.next(func() string { return lineLabel(at, l) })
		}
		switch how {
		case LostBefore:
			return errDrop
		case Thrown:
			fmt.Fprint(rw, "\r\n"+s.refuse()+"\r\nfake(config-elsewhere)# ")
			continue
		case Refused:
			fmt.Fprint(rw, "\r\n"+s.refuse()+"\r\n"+s.prompt())
			continue
		}
		out, err := s.line(l)
		if err != nil {
			return err
		}
		p := s.prompt()
		switch how {
		case LostAfter:
			return errDrop
		case PowerCut, Restarted:
			e.cutPower()
			return errDrop
		case OtherWords:
			out = "fake: something else"
		case Strange:
			fmt.Fprint(rw, "\r\nfake(config-elsewhere)# ")
			continue
		}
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
		if l = append(l, c); len(l) > shellLine {
			return "", errDrop
		}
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

	// What "write memory" keeps, and a restart brings back.
	savedPoints map[string]*tls.Certificate
	savedKeys   map[string]string
}

// save and restore are for the callers that hold c.mu.
func (c *ciscoState) save() {
	c.saves++
	c.savedPoints, c.savedKeys = maps.Clone(c.points), maps.Clone(c.keys)
}

func (c *ciscoState) restore() {
	c.points, c.keys = maps.Clone(c.savedPoints), maps.Clone(c.savedKeys)
}

// inventory counts certpush's trustpoints and key pairs.
func (c *ciscoState) inventory() (ours int, others []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range c.names() {
		if strings.HasPrefix(n, "certpush") {
			ours++
		} else {
			others = append(others, "trustpoint "+n)
		}
	}
	for _, n := range sortedNames(c.keys) {
		if strings.HasPrefix(n, "certpush") {
			ours++
		} else {
			others = append(others, "key pair "+n)
		}
	}
	return ours, others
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
	if c.e.flt.on("other-serial") {
		return "Certificate\n  Certificate Serial Number: 0bad\nCA Certificate\n  fake: its issuer"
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
