package apcnmc

import (
	"bufio"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush/internal/devmsg"
)

// scpPut and scpGet speak the SCP protocol like internal/sshx, but end the
// session after the last acknowledgement instead of waiting for an exit
// status: apc-p15-tool, which installs NMC certificates over SSH, notes that
// the card doesn't complete Go's exec-and-wait, and never waits on it.

func scpAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	if b == 0 {
		return nil
	}
	msg, _ := r.ReadString('\n')
	return fmt.Errorf("scp: %s", devmsg.Short(msg))
}

// withTimeout runs f and closes the session if it takes longer than d.
func withTimeout(s *ssh.Session, d time.Duration, f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		s.Close()
		return fmt.Errorf("scp: timed out after %s", d)
	}
}

func scpPut(client *ssh.Client, remotePath string, data []byte, timeout time.Duration) error {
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
	return withTimeout(s, timeout, func() error {
		if err := scpAck(r); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "C0644 %d %s\n", len(data), path.Base(remotePath)); err != nil {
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
		return w.Close()
	})
}

func scpGet(client *ssh.Client, remotePath string, timeout time.Duration) ([]byte, error) {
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
	r := bufio.NewReader(out)
	if err := s.Start("scp -f " + remotePath); err != nil {
		return nil, err
	}
	var data []byte
	err = withTimeout(s, timeout, func() error {
		if _, err := w.Write([]byte{0}); err != nil {
			return err
		}
		line, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("scp: %w", err)
		}
		if len(line) == 0 || line[0] != 'C' {
			return fmt.Errorf("scp: %s", strings.TrimSpace(strings.TrimLeft(line, "\x01\x02")))
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			return fmt.Errorf("scp: bad header %q", line)
		}
		size, err := strconv.Atoi(f[1])
		if err != nil || size < 0 || size > 1<<20 {
			return fmt.Errorf("scp: bad size %q", f[1])
		}
		if _, err := w.Write([]byte{0}); err != nil {
			return err
		}
		data = make([]byte, size)
		if _, err := io.ReadFull(r, data); err != nil {
			return err
		}
		if err := scpAck(r); err != nil {
			return err
		}
		_, _ = w.Write([]byte{0})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return data, nil
}
