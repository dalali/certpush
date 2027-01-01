// Package sshx holds the SSH helpers shared by providers that work over SSH:
// running commands, copying files with the SCP protocol and driving an
// interactive CLI that has no exec support.
package sshx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/homedir"
)

// Config holds SSH connection settings.
type Config struct {
	// Host is host or host:port (port 22 by default).
	Host     string
	User     string
	KeyFile  string
	Password string
	// KnownHosts defaults to ~/.ssh/known_hosts.
	KnownHosts      string
	InsecureHostKey bool
}

// Addr returns host:port.
func (c Config) Addr() string {
	if _, _, err := net.SplitHostPort(c.Host); err == nil {
		return c.Host
	}
	return net.JoinHostPort(UnbracketIPv6Host(c.Host), "22")
}

// UnbracketIPv6Host removes one bracket pair only from an IPv6 host
// literal without a port. It leaves other inputs to the caller's existing
// address handling.
func UnbracketIPv6Host(host string) string {
	if len(host) < 2 || host[0] != '[' || host[len(host)-1] != ']' {
		return host
	}
	literal := host[1 : len(host)-1]
	if strings.ContainsAny(literal, "[]/?#") || strings.IndexFunc(literal, unicode.IsSpace) >= 0 {
		return host
	}
	if addr, err := netip.ParseAddr(literal); err == nil && addr.Is6() {
		return literal
	}
	return host
}

// Hostname returns the host without the port.
func (c Config) Hostname() string {
	h, _, err := net.SplitHostPort(c.Addr())
	if err != nil {
		return c.Host
	}
	return h
}

// ClientConfig returns the login and host key check for c.
func (c Config) ClientConfig() (*ssh.ClientConfig, error) {
	var auth []ssh.AuthMethod
	if c.KeyFile != "" {
		pem, err := os.ReadFile(c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("read key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(pem)
		if err != nil {
			return nil, fmt.Errorf("parse key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if c.Password != "" {
		pw := c.Password
		auth = append(auth, ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			out := make([]string, len(qs))
			for i := range qs {
				out[i] = pw
			}
			return out, nil
		}))
	}
	var hostKey ssh.HostKeyCallback
	var algos []string
	if c.InsecureHostKey {
		hostKey = ssh.InsecureIgnoreHostKey() //nolint:gosec // explicit opt-in
	} else {
		p := c.KnownHosts
		if p == "" {
			home, err := homedir.Dir()
			if err != nil {
				return nil, fmt.Errorf("known_hosts: no home folder to look in (%w); name the file in the KNOWN_HOSTS setting", err)
			}
			p = filepath.Join(home, ".ssh", "known_hosts")
		}
		cb, err := knownhosts.New(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("known_hosts: %w; %s", err, addHostKey)
		}
		if err != nil {
			return nil, fmt.Errorf("known_hosts: %w", err)
		}
		hostKey = explainHostKey(cb, p)
		algos = HostKeyAlgorithms(cb, c.Addr())
	}
	return &ssh.ClientConfig{User: c.User, Auth: auth, HostKeyCallback: hostKey, HostKeyAlgorithms: algos, Timeout: 20 * time.Second}, nil
}

// addHostKey says how to make a host key known.
const addHostKey = "log in to the host once with ssh as the user certpush runs as, and accept its key after comparing the fingerprint with the device's own, or name another file in the KNOWN_HOSTS setting"

// explainHostKey is cb with an error that says what to do: which key the
// host showed, and whether known_hosts has none or another one for it.
func explainHostKey(cb ssh.HostKeyCallback, path string) ssh.HostKeyCallback {
	return func(host string, remote net.Addr, key ssh.PublicKey) error {
		err := cb(host, remote, key)
		var ke *knownhosts.KeyError
		if !errors.As(err, &ke) {
			return err
		}
		shown := key.Type() + " " + ssh.FingerprintSHA256(key)
		if len(ke.Want) == 0 {
			return fmt.Errorf("%w: %s has no key for %s, which showed %s; %s", err, path, host, shown, addHostKey)
		}
		return fmt.Errorf("%w: %s has another key for %s, which showed %s; if the device was replaced or reset, remove the old line and add the new key, otherwise something else may be answering at this address",
			err, path, host, shown)
	}
}

// CheckLogin logs in and out again, and runs nothing on the host.
func CheckLogin(ctx context.Context, c Config) error {
	client, err := Dial(ctx, c)
	if err != nil {
		return err
	}
	_ = client.Close()
	return nil
}

// Dial connects and closes the connection when ctx ends.
func Dial(ctx context.Context, c Config) (*ssh.Client, error) {
	cc, err := c.ClientConfig()
	if err != nil {
		return nil, err
	}
	client, err := DialContext(ctx, c.Addr(), cc)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	return client, nil
}

// DialContext is ssh.Dial bounded by ctx: ctx ending aborts the TCP connect
// and the SSH handshake, and closes the client later on. The handshake is
// also bounded by cc.Timeout when set. Without a caller deadline, a
// connection has a five-minute lifetime. Callers can set a deadline to
// choose a different budget. No timer remains after the client closes.
func DialContext(ctx context.Context, addr string, cc *ssh.ClientConfig) (*ssh.Client, error) {
	return dialContext(ctx, addr, cc, 5*time.Minute)
}

func dialContext(ctx context.Context, addr string, cc *ssh.ClientConfig, fallback time.Duration) (_ *ssh.Client, resultErr error) {
	cancel := func() {}
	if _, ok := ctx.Deadline(); !ok {
		ctx, cancel = context.WithTimeout(ctx, fallback)
	}
	defer func() {
		if resultErr != nil {
			cancel()
		}
	}()
	d := net.Dialer{Timeout: cc.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if cc.Timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(cc.Timeout))
	}
	stopHandshake := context.AfterFunc(ctx, func() { conn.Close() })
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cc)
	if !stopHandshake() {
		// ctx ended during the handshake and the connection is closed.
		if err == nil {
			sc.Close()
		}
		return nil, ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(sc, chans, reqs)
	stop := context.AfterFunc(ctx, func() { client.Close() })
	go func() {
		// Returns once the connection shuts down, by Close or otherwise.
		_ = client.Wait()
		stop()
		cancel()
	}()
	return client, nil
}

// RunError is a command that failed. Output is what the device wrote,
// already shortened by devmsg.Short.
type RunError struct {
	Cmd    string
	Err    error
	Output string
}

func (e *RunError) Error() string {
	if e.Output == "" {
		return fmt.Sprintf("%q: %v", e.Cmd, e.Err)
	}
	return fmt.Sprintf("%q: %v: %s", e.Cmd, e.Err, e.Output)
}
func (e *RunError) Unwrap() error { return e.Err }

// SafeError is the error without what the device wrote, for devmsg.Upload.
func (e *RunError) SafeError() string {
	var x *ssh.ExitError
	if errors.As(e.Err, &x) {
		return fmt.Sprintf("%q: exit status %d", e.Cmd, x.ExitStatus())
	}
	return fmt.Sprintf("%q: %s", e.Cmd, devmsg.Safe(e.Err))
}

// Run runs one command, feeding stdin when not nil, and returns stdout.
func Run(client *ssh.Client, cmd string, stdin []byte) (string, error) {
	s, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	if stdin != nil {
		s.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	s.Stdout, s.Stderr = &stdout, &stderr
	if err := s.Run(cmd); err != nil {
		msg := devmsg.Short(stderr.String())
		if msg == "" {
			msg = devmsg.Short(stdout.String())
		}
		return stdout.String(), &RunError{Cmd: cmd, Err: err, Output: msg}
	}
	return stdout.String(), nil
}

// Quote quotes a string for a POSIX shell.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func scpAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	if b == 0 {
		return nil
	}
	msg, _ := r.ReadString('\n')
	return devmsg.Said("scp refused the file", msg)
}

// SCPUpload writes data to remotePath with the SCP protocol ("scp -t").
func SCPUpload(client *ssh.Client, remotePath string, data []byte, mode os.FileMode) error {
	s, err := client.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	w, err := s.StdinPipe()
	if err != nil {
		return err
	}
	out, err := s.StdoutPipe()
	if err != nil {
		return err
	}
	r := bufio.NewReader(out)
	if err := s.Start("scp -t " + remotePath); err != nil {
		return err
	}
	if err := scpAck(r); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "C%04o %d %s\n", mode.Perm(), len(data), path.Base(remotePath)); err != nil {
		return err
	}
	if err := scpAck(r); err != nil {
		return err
	}
	if _, err := w.Write(append(append([]byte{}, data...), 0)); err != nil {
		return err
	}
	if err := scpAck(r); err != nil {
		return err
	}
	w.Close()
	return s.Wait()
}

// maxSCPDownload is the largest file SCPDownload takes: CSRs and
// certificates are a few kilobytes.
const maxSCPDownload = 1 << 20

// scpSize reads the size from an SCP "C" header line, refusing one that
// is negative or larger than maxSCPDownload.
func scpSize(line string) (int, error) {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return 0, errors.New("scp: the device's file header can't be read")
	}
	size, err := strconv.Atoi(fields[1])
	if err != nil || size < 0 || size > maxSCPDownload {
		return 0, fmt.Errorf("scp: the device announced a file size certpush doesn't take (at most %d bytes)", maxSCPDownload)
	}
	return size, nil
}

// readSCPLine reads one header line of at most 1 KiB.
func readSCPLine(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for b.Len() < 1024 {
		c, err := r.ReadByte()
		if err != nil {
			return "", fmt.Errorf("scp: %w", err)
		}
		b.WriteByte(c)
		if c == '\n' {
			return b.String(), nil
		}
	}
	return "", errors.New("scp: the device's file header is too long")
}

// SCPDownload reads remotePath with the SCP protocol ("scp -f").
func SCPDownload(client *ssh.Client, remotePath string) ([]byte, error) {
	s, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	w, err := s.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := s.StdoutPipe()
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(io.LimitReader(out, maxSCPDownload+4096))
	if err := s.Start("scp -f " + remotePath); err != nil {
		return nil, err
	}
	if _, err := w.Write([]byte{0}); err != nil {
		return nil, err
	}
	line, err := readSCPLine(r)
	if err != nil {
		return nil, err
	}
	if len(line) == 0 || line[0] != 'C' {
		return nil, devmsg.Said("scp refused the download", strings.TrimLeft(line, "\x01\x02"))
	}
	size, err := scpSize(line)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write([]byte{0}); err != nil {
		return nil, err
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	if err := scpAck(r); err != nil {
		return nil, err
	}
	_, _ = w.Write([]byte{0})
	w.Close()
	_ = s.Wait()
	return data, nil
}

// Shell drives an interactive CLI such as an appliance menu shell that
// doesn't accept exec requests.
type Shell struct {
	s      *ssh.Session
	w      io.WriteCloser
	r      *bufio.Reader
	prompt string
}

// OpenShell starts a shell with a pseudo terminal and waits for prompt.
func OpenShell(client *ssh.Client, prompt string, timeout time.Duration) (*Shell, error) {
	s, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	if err := s.RequestPty("vt100", 200, 2000, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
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
	sh := &Shell{s: s, w: w, r: bufio.NewReader(out), prompt: prompt}
	if _, err := sh.readUntil(prompt, timeout); err != nil {
		s.Close()
		return nil, fmt.Errorf("waiting for prompt %q: %w", prompt, err)
	}
	return sh, nil
}

func (sh *Shell) readUntil(marker string, timeout time.Duration) (string, error) {
	type res struct {
		out string
		err error
	}
	ch := make(chan res, 1)
	go func() {
		var buf strings.Builder
		for {
			b, err := sh.r.ReadByte()
			if err != nil {
				ch <- res{buf.String(), err}
				return
			}
			buf.WriteByte(b)
			if strings.HasSuffix(buf.String(), marker) {
				ch <- res{buf.String(), nil}
				return
			}
		}
	}()
	select {
	case r := <-ch:
		return r.out, r.err
	case <-time.After(timeout):
		sh.s.Close()
		return "", fmt.Errorf("timed out after %s: %w", timeout, context.DeadlineExceeded)
	}
}

// Command sends one line and returns the output up to the next prompt.
func (sh *Shell) Command(line string, timeout time.Duration) (string, error) {
	data := line + "\r\n"
	n, err := io.WriteString(sh.w, data)
	if err != nil {
		return "", err
	}
	if n != len(data) {
		return "", io.ErrShortWrite
	}
	out, err := sh.readUntil(sh.prompt, timeout)
	out = strings.TrimSuffix(out, sh.prompt)
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), line)), err
}

// Send writes a line without waiting for the prompt, for commands that
// end the session such as a reboot confirmation.
func (sh *Shell) Send(line string) error {
	data := line + "\r\n"
	n, err := io.WriteString(sh.w, data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// Expect waits for marker after a Send.
func (sh *Shell) Expect(marker string, timeout time.Duration) (string, error) {
	return sh.readUntil(marker, timeout)
}

// Close ends the session.
func (sh *Shell) Close() error { return sh.s.Close() }

// HostKeyAlgorithms returns the host key algorithms that known_hosts holds for
// addr, so the client asks the server for a key type it can check. Without
// it, Go offers its own preference order and a server that also has, say, an
// ECDSA key fails with "key mismatch" when known_hosts (as OpenSSH writes it)
// only holds the ed25519 one. It returns nil when nothing is known.
func HostKeyAlgorithms(cb ssh.HostKeyCallback, addr string) []string {
	// Asking about a key no host has makes the callback list the known keys.
	probe, err := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		return nil
	}
	var ke *knownhosts.KeyError
	if !errors.As(cb(addr, &net.TCPAddr{}, probe), &ke) || len(ke.Want) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(a string) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, k := range ke.Want {
		switch t := k.Key.Type(); t {
		case ssh.KeyAlgoRSA:
			add(ssh.KeyAlgoRSASHA512)
			add(ssh.KeyAlgoRSASHA256)
			add(ssh.KeyAlgoRSA)
		default:
			add(t)
		}
	}
	return out
}
