package traefik

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"github.com/dalali/certpush"
	"golang.org/x/crypto/ssh"
)

// The guarded rename is the publication boundary. A nonzero status cannot
// distinguish the ownership guard failing from mv failing after it changed
// the watched file; a lost SSH acknowledgement is also ambiguous. Retain
// the generation and do not prune. A successful rename still only
// acknowledges publication, not the file provider's reload.
// https://doc.traefik.io/traefik/reference/install-configuration/providers/others/file/
func publishUnknown(ctx context.Context, err error) error {
	reason := safePublishFailure(err)
	if marker := ctx.Err(); marker != nil && !errors.Is(reason, marker) {
		reason = errors.Join(reason, marker)
	}
	return publishOutcomeError{reason: reason}
}

// The original SSH RunError includes the command and remote output. Retain
// only our own diagnostic and safe causes in the whole error tree.
type publishOutcomeError struct{ reason error }

func (e publishOutcomeError) Error() string {
	return fmt.Sprintf("traefik: could not publish dedicated configuration; outcome not confirmed, staged generation retained: %s: %s", certpush.ErrOutcomeUnknown, e.reason)
}
func (e publishOutcomeError) SafeError() string { return e.Error() }
func (e publishOutcomeError) Unwrap() []error   { return []error{certpush.ErrOutcomeUnknown, e.reason} }

type publishExitStatus int

func (e publishExitStatus) Error() string   { return fmt.Sprintf("SSH exit status %d", int(e)) }
func (e publishExitStatus) ExitStatus() int { return int(e) }

func safePublishFailure(err error) error {
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		return publishExitStatus(exit.ExitStatus())
	}
	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) {
		return &ssh.ExitMissingError{}
	}
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return errors.New("SSH publication command or acknowledgement interrupted")
}
