package traefik

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"golang.org/x/crypto/ssh"
)

// The watched configuration has not been published yet. Preserve the
// failure's safe classification and caller cancellation without claiming
// that the live installation may have succeeded. A failed staging transfer
// can leave a private staging artifact, but must never trigger a publish.
func prepublishFailure(ctx context.Context, operation string, err error) error {
	reason := safePrepublishFailure(err)
	if marker := ctx.Err(); marker != nil && !errors.Is(reason, marker) {
		reason = errors.Join(reason, marker)
	}
	return prepublishError{operation: operation, reason: reason}
}

// Do not retain the raw SSH command, SCP acknowledgement, remote error text
// or path, even in an unwrapped error. The numeric exit status and known
// standard transport/caller markers suffice for downstream classification.
type prepublishError struct {
	operation string
	reason    error
}

func (e prepublishError) Error() string     { return fmt.Sprintf("traefik: %s: %s", e.operation, e.reason) }
func (e prepublishError) SafeError() string { return e.Error() }
func (e prepublishError) Unwrap() error     { return e.reason }

func safePrepublishFailure(err error) error {
	var exit interface{ ExitStatus() int }
	if errors.As(err, &exit) {
		return publishExitStatus(exit.ExitStatus())
	}
	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) {
		return &ssh.ExitMissingError{}
	}
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, io.ErrClosedPipe, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE, syscall.ECONNREFUSED} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return errors.New("SSH operation or acknowledgement failed")
}
