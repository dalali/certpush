package sshx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
)

const (
	maxSCPLine = 1024
	// CSRs and certificates are ordinarily a few kilobytes.
	maxSCPDownload = 1 << 20
)

// SCP commands may be parsed by a POSIX shell or an appliance CLI. Do not
// assume shell quoting or "--" works on the latter. Support plain ASCII
// filename components and the IOS filesystem prefix (e.g. bootflash:file).
// No options, shell metacharacters, empty components or traversal.
func scpPath(name string) bool {
	if name == "" || len(name) > 4096 || len(path.Base(name)) > maxSCPLine-40 ||
		strings.HasPrefix(name, "-") || strings.HasPrefix(path.Base(name), "-") {
		return false
	}
	if strings.Contains(name, ":") {
		prefix, rest, _ := strings.Cut(name, ":")
		if prefix == "" || strings.HasPrefix(prefix, "-") || strings.Contains(rest, "/") || strings.HasPrefix(rest, "-") ||
			strings.IndexFunc(prefix, func(c rune) bool {
				return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-')
			}) >= 0 {
			return false
		}
		name = rest
	} else {
		name = strings.TrimPrefix(name, "/")
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." ||
			strings.IndexFunc(part, func(c rune) bool {
				return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.')
			}) >= 0 {
			return false
		}
	}
	return true
}

type scpExitStatus int

func (e scpExitStatus) Error() string   { return fmt.Sprintf("scp: SSH exit status %d", int(e)) }
func (e scpExitStatus) ExitStatus() int { return int(e) }

// SSH exit/channel errors can contain remote-controlled strings. Keep only
// the known transport and numeric classifications, without the original
// error tree (including signal text and channel-open messages).
func safeSCPError(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, io.ErrClosedPipe, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNABORTED, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) && exit != nil {
		facts = append(facts, scpExitStatus(exit.ExitStatus()))
	}
	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) && missing != nil {
		facts = append(facts, &ssh.ExitMissingError{})
	}
	var channel *ssh.OpenChannelError
	if errors.As(err, &channel) && channel != nil {
		facts = append(facts, &ssh.OpenChannelError{Reason: channel.Reason, Message: "could not open the SSH transfer channel"})
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, context.DeadlineExceeded)
	}
	if len(facts) == 0 {
		return errors.New("scp: SSH operation did not complete")
	}
	return errors.Join(facts...)
}

// readSCPLine reads only a complete header or refusal line of at most 1 KiB.
func readSCPLine(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for b.Len() < maxSCPLine {
		c, err := r.ReadByte()
		if err != nil {
			return "", safeSCPError(err)
		}
		b.WriteByte(c)
		if c == '\n' {
			return b.String(), nil
		}
	}
	return "", errors.New("scp: the device's protocol line is too long")
}

func scpAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return safeSCPError(err)
	}
	switch b {
	case 0:
		return nil
	case 1, 2:
		if _, err := readSCPLine(r); err != nil {
			return err
		}
		return errors.New("scp: the device refused the file")
	default:
		return errors.New("scp: invalid acknowledgement")
	}
}

func scpWrite(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err != nil {
		return safeSCPError(err)
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}

// SCPUpload writes data to a plain, validated remote path (see scpPath).
// The appliance must acknowledge the header and file, then exit successfully.
// Never replay an uncertain transfer.
func SCPUpload(client *ssh.Client, remotePath string, data []byte, mode os.FileMode) error {
	if !scpPath(remotePath) {
		return errors.New("scp: invalid remote file path")
	}
	s, err := client.NewSession()
	if err != nil {
		return safeSCPError(err)
	}
	defer s.Close()
	w, err := s.StdinPipe()
	if err != nil {
		return safeSCPError(err)
	}
	out, err := s.StdoutPipe()
	if err != nil {
		return safeSCPError(err)
	}
	if err := s.Start("scp -t " + remotePath); err != nil {
		return safeSCPError(err)
	}
	return scpUpload(w, bufio.NewReader(out), remotePath, data, mode, s.Wait)
}

func scpUpload(w io.WriteCloser, r *bufio.Reader, remotePath string, data []byte, mode os.FileMode, wait func() error) error {
	if err := scpAck(r); err != nil {
		return err
	}
	header := fmt.Sprintf("C%04o %d %s\n", mode.Perm(), len(data), path.Base(remotePath))
	if err := scpWrite(w, []byte(header)); err != nil {
		return err
	}
	if err := scpAck(r); err != nil {
		return err
	}
	if err := scpWrite(w, append(append([]byte{}, data...), 0)); err != nil {
		return err
	}
	if err := scpAck(r); err != nil {
		return err
	}
	return scpCompletedCloseAndWait(w, wait)
}

// Only call after every required SCP write and protocol acknowledgement.
// The SSH channel can already have closed after delivering the final ACK
// and exit status, in which case the stdin CloseWrite returns raw io.EOF.
// Discard that exact EOF only with an independently successful SSH Wait;
// a failed, short, or unconfirmed protocol write never reaches this step.
func scpCompletedCloseAndWait(w io.WriteCloser, wait func() error) error {
	closeErr := w.Close()
	if closeErr != nil && closeErr != io.EOF {
		return safeSCPError(closeErr)
	}
	if err := wait(); err != nil {
		return errors.Join(safeSCPError(closeErr), safeSCPError(err))
	}
	return nil
}

func scpHeader(line string) (size int, name string, err error) {
	bad := errors.New("scp: the device's file header can't be read")
	if len(line) > maxSCPLine {
		return 0, "", bad
	}
	line, complete := strings.CutSuffix(line, "\n")
	fields := strings.Split(line, " ")
	if !complete || len(fields) != 3 || len(fields[0]) != 5 || fields[0][0] != 'C' ||
		strings.IndexFunc(fields[0][1:], func(c rune) bool { return c < '0' || c > '7' }) >= 0 ||
		fields[1] == "" || strings.IndexFunc(fields[1], func(c rune) bool { return c < '0' || c > '9' }) >= 0 ||
		!scpPath(fields[2]) {
		return 0, "", bad
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil || n > maxSCPDownload {
		return 0, "", fmt.Errorf("scp: the device announced a file size certpush doesn't take (at most %d bytes)", maxSCPDownload)
	}
	return n, fields[2], nil
}

// scpSize is also used by the header boundary tests.
func scpSize(line string) (int, error) {
	n, _, err := scpHeader(line)
	return n, err
}

// SCPDownload reads a single file from a plain, validated remote path. A
// complete header must name the requested file, not merely some other file
// whose payload happens to parse. Require the final handshake and exit.
func SCPDownload(client *ssh.Client, remotePath string) ([]byte, error) {
	if !scpPath(remotePath) {
		return nil, errors.New("scp: invalid remote file path")
	}
	s, err := client.NewSession()
	if err != nil {
		return nil, safeSCPError(err)
	}
	defer s.Close()
	w, err := s.StdinPipe()
	if err != nil {
		return nil, safeSCPError(err)
	}
	out, err := s.StdoutPipe()
	if err != nil {
		return nil, safeSCPError(err)
	}
	if err := s.Start("scp -f " + remotePath); err != nil {
		return nil, safeSCPError(err)
	}
	return scpDownload(w, bufio.NewReader(io.LimitReader(out, maxSCPDownload+4096)), remotePath, s.Wait)
}

func scpDownload(w io.WriteCloser, r *bufio.Reader, remotePath string, wait func() error) ([]byte, error) {
	if err := scpWrite(w, []byte{0}); err != nil {
		return nil, err
	}
	line, err := readSCPLine(r)
	if err != nil {
		return nil, err
	}
	if line[0] == 1 || line[0] == 2 {
		return nil, errors.New("scp: the device refused the download")
	}
	size, name, err := scpHeader(line)
	if err != nil {
		return nil, err
	}
	// Some sources return the requested whole path, others its basename.
	// Neither a different parent nor an arbitrary basename is acceptable.
	if name != remotePath && name != path.Base(remotePath) {
		return nil, errors.New("scp: unexpected file name")
	}
	if err := scpWrite(w, []byte{0}); err != nil {
		return nil, err
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, safeSCPError(err)
	}
	if err := scpAck(r); err != nil {
		return nil, err
	}
	if err := scpWrite(w, []byte{0}); err != nil {
		return nil, err
	}
	if err := scpCompletedCloseAndWait(w, wait); err != nil {
		return nil, err
	}
	return data, nil
}
