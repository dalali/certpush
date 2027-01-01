package ciscoiosxe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"github.com/dalali/certpush/internal/ciscocli"
	"github.com/dalali/certpush/internal/devmsg"
	"golang.org/x/crypto/ssh"
)

type safeTimeout struct{}

func (safeTimeout) Error() string   { return "timed out" }
func (safeTimeout) Timeout() bool   { return true }
func (safeTimeout) Temporary() bool { return false }

func hasTimeout(err error) bool {
	if err == nil {
		return false
	}
	if n, ok := err.(net.Error); ok && n.Timeout() {
		return true
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			if hasTimeout(child) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return hasTimeout(e.Unwrap())
	}
	return false
}

// safeCause retains only known classifications, never remote output or commands.
func safeCause(ctx context.Context, err error) error {
	var causes []error
	for _, marker := range []error{ciscocli.ErrCLI, context.Canceled, context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET} {
		if errors.Is(err, marker) || errors.Is(ctx.Err(), marker) {
			causes = append(causes, marker)
		}
	}
	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) {
		causes = append(causes, &ssh.ExitMissingError{})
	}
	if hasTimeout(err) && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		causes = append(causes, safeTimeout{})
	}
	if len(causes) == 0 {
		return errors.New("CLI operation did not complete")
	}
	return errors.Join(causes...)
}

type cliRefusal struct {
	op    string
	cause error
}

func (e *cliRefusal) Error() string     { return e.op + ": device reported an error" }
func (e *cliRefusal) SafeError() string { return e.Error() }
func (e *cliRefusal) Unwrap() error     { return e.cause }
func (e *cliRefusal) DeviceRefused()    {}

// A refusal is definite only for this phase. Once an earlier mutation
// completed, it cannot prove that the overall installation did not change
// the device. Preserve CLI/cancellation facts, but not a refusal disposition.
func phaseFailure(ctx context.Context, op string, err error, mutation, progressed bool) error {
	cause := safeCause(ctx, err)
	if progressed {
		return devmsg.OutcomeUnknown(op, cause)
	}
	if mutation && errors.Is(err, ciscocli.ErrCLI) {
		return &cliRefusal{op, cause}
	}
	if mutation {
		return devmsg.OutcomeUnknown(op, cause)
	}
	return fmt.Errorf("%s: %w", op, cause)
}
