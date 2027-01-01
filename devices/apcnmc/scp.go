package apcnmc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush/internal/devmsg"
)

// The SCP exchange ends after the final protocol acknowledgement; NMC3
// does not reliably return an SSH exec exit status. No retry of a possible
// file mutation is made. Protocol errors and device text are never printed.
type scpRefusal struct{ missing bool }

func (e *scpRefusal) Error() string     { return "scp: card refused the file" }
func (e *scpRefusal) SafeError() string { return e.Error() }
func (e *scpRefusal) DeviceRefused()    {}

// readSCPLine bounds an SCP protocol header or error message to the small
// reader buffer. It does not expose an overlong or malformed device reply.
func readSCPLine(r *bufio.Reader) (string, error) {
	b, err := r.ReadSlice('\n')
	if err != nil {
		return "", safeAPCCause(err)
	}
	return string(b), nil
}

func scpError(r *bufio.Reader, code byte) error {
	if code != 1 && code != 2 {
		return devmsg.Own("scp: invalid acknowledgement")
	}
	line, err := readSCPLine(r)
	if err != nil {
		return err
	}
	return &scpRefusal{missing: strings.HasSuffix(strings.ToLower(strings.TrimSpace(line)), "no such file or directory")}
}

func scpAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return safeAPCCause(err)
	}
	if b == 0 {
		return nil
	}
	return scpError(r, b)
}

func writeSCP(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err != nil {
		return safeAPCCause(err)
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}

func scpPutContext(ctx context.Context, client *ssh.Client, remotePath string, data []byte, timeout time.Duration) error {
	work, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Dial may close the SSH connection through a sibling context
	// before cancellation has propagated from the caller to work.
	// Check both contexts at each mutation boundary and retain both
	// safe causes when an acknowledgement or write fails.
	stopped := func() error { return errors.Join(work.Err(), ctx.Err()) }
	if err := stopped(); err != nil {
		return err
	}
	stop := context.AfterFunc(work, func() { _ = client.Close() })
	defer stop()
	cause := func(err error) error { return errors.Join(safeAPCCause(err), stopped()) }
	uncertain := func(err error) error { return devmsg.OutcomeUnknown("apc: copy certificate to the card", cause(err)) }
	s, err := client.NewSession()
	if err != nil {
		return cause(err)
	}
	defer s.Close()
	w, err := s.StdinPipe()
	if err != nil {
		return cause(err)
	}
	out, err := s.StdoutPipe()
	if err != nil {
		return cause(err)
	}
	r := bufio.NewReader(out)
	if err = s.Start("scp -t " + remotePath); err != nil {
		return cause(err)
	}
	if err = scpAck(r); err != nil {
		return errors.Join(err, stopped())
	}
	if err = stopped(); err != nil {
		return err
	}
	// The C header can create/truncate the configured staging file. A
	// failed or lost acknowledgement from this point is uncertain.
	header := fmt.Sprintf("C0644 %d %s\n", len(data), path.Base(remotePath))
	if err = writeSCP(w, []byte(header)); err != nil {
		return uncertain(err)
	}
	if err = scpAck(r); err != nil {
		return uncertain(err)
	}
	if err = stopped(); err != nil {
		return uncertain(err)
	}
	if err = writeSCP(w, append(append([]byte{}, data...), 0)); err != nil {
		return uncertain(err)
	}
	if err = scpAck(r); err != nil {
		return uncertain(err)
	}
	// The complete final protocol ACK confirms the file. Closing this
	// nonpersistent SCP pipe is best-effort and cannot erase that fact.
	_ = w.Close()
	return nil
}

func scpGetContext(ctx context.Context, client *ssh.Client, remotePath string, timeout time.Duration) ([]byte, error) {
	work, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := work.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(work, func() { _ = client.Close() })
	defer stop()
	cause := func(err error) error { return errors.Join(safeAPCCause(err), work.Err()) }
	s, err := client.NewSession()
	if err != nil {
		return nil, cause(err)
	}
	defer s.Close()
	w, err := s.StdinPipe()
	if err != nil {
		return nil, cause(err)
	}
	out, err := s.StdoutPipe()
	if err != nil {
		return nil, cause(err)
	}
	r := bufio.NewReader(out)
	if err = s.Start("scp -f " + remotePath); err != nil {
		return nil, cause(err)
	}
	if err = writeSCP(w, []byte{0}); err != nil {
		return nil, cause(err)
	}
	code, err := r.ReadByte()
	if err != nil {
		return nil, cause(err)
	}
	if code != 'C' {
		return nil, errors.Join(scpError(r, code), work.Err())
	}
	line, err := readSCPLine(r)
	if err != nil {
		return nil, errors.Join(err, work.Err())
	}
	fields := strings.Fields(line)
	if len(fields) != 3 || len(fields[0]) != 4 || strings.IndexFunc(fields[0], func(c rune) bool { return c < '0' || c > '7' }) >= 0 {
		return nil, devmsg.Own("scp: invalid file header")
	}
	if strings.TrimPrefix(fields[2], "/") != strings.TrimPrefix(remotePath, "/") && fields[2] != path.Base(remotePath) {
		return nil, devmsg.Own("scp: unexpected file name")
	}
	size, err := strconv.Atoi(fields[1])
	if err != nil || size <= 0 || size > 1<<20 {
		return nil, devmsg.Own("scp: bad size")
	}
	if err = writeSCP(w, []byte{0}); err != nil {
		return nil, cause(err)
	}
	data := make([]byte, size)
	if _, err = io.ReadFull(r, data); err != nil {
		return nil, cause(err)
	}
	if err = scpAck(r); err != nil {
		return nil, errors.Join(err, work.Err())
	}
	// The selected, bounded file and complete server ACK were received.
	// Its PEM/CSR validation is performed by the caller.
	_ = writeSCP(w, []byte{0})
	return data, nil
}
