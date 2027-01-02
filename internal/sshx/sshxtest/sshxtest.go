// Package sshxtest is a fake SSH server for provider tests. It accepts user
// "admin" with password "pw", keeps files written with SCP in memory,
// records exec commands and answers an interactive shell through a handler.
package sshxtest

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Exec is one recorded exec request.
type Exec struct {
	Cmd   string
	Stdin string
}

// Server is a running fake.
type Server struct {
	Addr string
	// SCPExec overrides a synthetic SCP exec exchange when set.
	SCPExec func(string, ssh.Channel)

	mu    sync.Mutex
	Files map[string][]byte
	execs []Exec
	lines []string

	// OnExec answers a non-SCP command; the default prints nothing and exits 0.
	// An answer of Drop closes the whole connection instead, without a reply,
	// as a network that goes away in the middle of a command.
	OnExec func(cmd, stdin string) (out string, status uint32)
	// HoldExec can pause an accepted exec request before it reads stdin.
	// Tests close the returned channel to release the stalled handler.
	HoldExec func(cmd string) <-chan struct{}
	// Prompt is written after the banner and after every shell line.
	Prompt string
	// OnLine answers one shell line.
	OnLine func(line string) string
	// Shell, when set, takes over a shell session in place of the
	// line-by-line Prompt and OnLine fake.
	Shell func(rw io.ReadWriter)
	// RefuseSCP, when set, refuses every SCP upload with this message.
	RefuseSCP string
	// AnyKey lets "admin" in with any key too.
	AnyKey bool
	// Refuse, when set, says whether a request after the login is refused.
	// Its kind is "session", "pty-req", "shell" or "exec".
	Refuse func(kind string) bool
	// Optional synthetic upload boundaries. Returning false closes the
	// SCP channel before its next protocol ACK, without changing defaults.
	SCPAfterHeader func() bool
	SCPAfterData   func() bool

	// conns are the accepted connections, closed with the listener when
	// the test ends; closed is set then, so a late one is closed at once.
	connMu sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

// Drop is an OnExec answer that cuts the connection the command came on.
const Drop = "\x00drop"

// Start runs a fake server until the test ends.
func Start(t *testing.T) *Server {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "admin" && string(p) == "pw" {
			return nil, nil
		}
		return nil, fmt.Errorf("denied")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Addr: ln.Addr().String(), Files: map[string][]byte{}, Prompt: "> ", conns: map[net.Conn]struct{}{}}
	cfg.PublicKeyCallback = func(c ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
		if srv.AnyKey && c.User() == "admin" {
			return nil, nil
		}
		return nil, fmt.Errorf("denied")
	}
	accepting := make(chan struct{})
	// Closing the connections as well as the listener ends their SSH
	// sessions, so a failed test or a stuck handler leaves no socket open.
	t.Cleanup(func() {
		ln.Close()
		<-accepting
		srv.closeConns()
	})
	go func() {
		defer close(accepting)
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			if !srv.track(nc) {
				nc.Close()
				continue
			}
			go func() {
				defer srv.untrack(nc)
				srv.serve(nc, cfg)
			}()
		}
	}()
	return srv
}

// track records an accepted connection; false means the test has ended.
func (s *Server) track(nc net.Conn) bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.closed {
		return false
	}
	s.conns[nc] = struct{}{}
	return true
}

// untrack forgets a connection whose session is over and closes it.
func (s *Server) untrack(nc net.Conn) {
	s.connMu.Lock()
	delete(s.conns, nc)
	s.connMu.Unlock()
	nc.Close()
}

// closeConns closes every connection still open.
func (s *Server) closeConns() {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	s.closed = true
	for nc := range s.conns {
		nc.Close()
	}
}

// Execs returns the recorded commands, SCP transfers excluded.
func (s *Server) Execs() []Exec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Exec{}, s.execs...)
}

// Lines returns the shell lines received.
func (s *Server) Lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.lines...)
}

// File returns a file written with SCP.
// SetFile updates synthetic file data under the same lock as SCP.
func (s *Server) SetFile(name string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Files[name] = append([]byte(nil), data...)
}

func (s *Server) File(name string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.Files[name]
	return b, ok
}

func (s *Server) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if s.Refuse != nil && s.Refuse("session") {
			_ = nch.Reject(ssh.Prohibited, "refused")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go s.channel(nc, ch, creqs)
	}
}

func exitStatus(ch ssh.Channel, code uint32) {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, code)
	_, _ = ch.SendRequest("exit-status", false, b)
}

func (s *Server) channel(nc net.Conn, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if s.Refuse != nil && s.Refuse(req.Type) {
			_ = req.Reply(false, nil)
			continue
		}
		switch req.Type {
		case "pty-req", "env":
			_ = req.Reply(true, nil)
		case "shell":
			_ = req.Reply(true, nil)
			if s.Shell != nil {
				s.Shell(ch)
			} else {
				s.shell(ch)
			}
			return
		case "exec":
			n := binary.BigEndian.Uint32(req.Payload[:4])
			cmd := string(req.Payload[4 : 4+n])
			_ = req.Reply(true, nil)
			if s.HoldExec != nil {
				if hold := s.HoldExec(cmd); hold != nil {
					<-hold
					return
				}
			}
			switch {
			case s.SCPExec != nil && (strings.HasPrefix(cmd, "scp -t ") || strings.HasPrefix(cmd, "scp -f ")):
				s.SCPExec(cmd, ch)
			case strings.HasPrefix(cmd, "scp -t "):
				s.scpSink(ch, strings.TrimPrefix(cmd, "scp -t "))
			case strings.HasPrefix(cmd, "scp -f "):
				s.scpSource(ch, strings.TrimPrefix(cmd, "scp -f "))
			default:
				data, _ := io.ReadAll(ch)
				s.mu.Lock()
				s.execs = append(s.execs, Exec{cmd, string(data)})
				s.mu.Unlock()
				var out string
				var code uint32
				if s.OnExec != nil {
					out, code = s.OnExec(cmd, string(data))
				}
				if out == Drop {
					_ = nc.Close()
					return
				}
				_, _ = io.WriteString(ch, out)
				exitStatus(ch, code)
			}
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (s *Server) shell(ch ssh.Channel) {
	_, _ = io.WriteString(ch, "fake appliance\r\n"+s.Prompt)
	r := bufio.NewReader(ch)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		s.mu.Lock()
		s.lines = append(s.lines, line)
		s.mu.Unlock()
		out := ""
		if s.OnLine != nil {
			out = s.OnLine(line)
		}
		if out == "\x00close" {
			return
		}
		_, _ = io.WriteString(ch, line+"\r\n"+out+"\r\n"+s.Prompt)
	}
}

func (s *Server) scpSink(ch ssh.Channel, target string) {
	r := bufio.NewReader(ch)
	if s.RefuseSCP != "" {
		_, _ = io.WriteString(ch, "\x01"+s.RefuseSCP+"\n")
		exitStatus(ch, 1)
		return
	}
	_, _ = ch.Write([]byte{0})
	hdr, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(hdr, "C") {
		return
	}
	f := strings.Fields(hdr)
	size, _ := strconv.Atoi(f[1])
	if s.SCPAfterHeader != nil && !s.SCPAfterHeader() {
		return
	}
	_, _ = ch.Write([]byte{0})
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return
	}
	_, _ = r.ReadByte()
	s.mu.Lock()
	s.Files[target] = data
	s.mu.Unlock()
	if s.SCPAfterData != nil && !s.SCPAfterData() {
		return
	}
	_, _ = ch.Write([]byte{0})
	_, _ = io.ReadAll(r)
	exitStatus(ch, 0)
}

func (s *Server) scpSource(ch ssh.Channel, name string) {
	r := bufio.NewReader(ch)
	if b, err := r.ReadByte(); err != nil || b != 0 {
		return
	}
	data, ok := s.File(name)
	if !ok {
		_, _ = io.WriteString(ch, "\x01scp: "+name+": No such file or directory\n")
		exitStatus(ch, 1)
		return
	}
	fmt.Fprintf(ch, "C0644 %d %s\n", len(data), name)
	if b, err := r.ReadByte(); err != nil || b != 0 {
		return
	}
	_, _ = ch.Write(append(append([]byte{}, data...), 0))
	_, _ = r.ReadByte()
	_, _ = io.ReadAll(r)
	exitStatus(ch, 0)
}
