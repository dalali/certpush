package sshdev

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
)

// commandNotSent marks a failure opening an SSH session, before an exec
// request could be sent. A failure from Run itself is not this evidence.
type commandNotSent struct{ error }

func (e commandNotSent) Unwrap() error { return e.error }

func notSent(err error) bool {
	var before commandNotSent
	return errors.As(err, &before)
}

type safeExitStatus int

func (s safeExitStatus) Error() string   { return fmt.Sprintf("exit status %d", s) }
func (s safeExitStatus) ExitStatus() int { return int(s) }

type safeSSHTimeout struct{}

func (safeSSHTimeout) Error() string   { return "timed out" }
func (safeSSHTimeout) Timeout() bool   { return true }
func (safeSSHTimeout) Temporary() bool { return false }

func hasSSHTimeout(err error) bool {
	if err == nil {
		return false
	}
	if n, ok := err.(net.Error); ok && n.Timeout() {
		return true
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			if hasSSHTimeout(child) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return hasSSHTimeout(e.Unwrap())
	}
	return false
}

// sshCause retains only safe typed diagnostic facts. SSH ExitError may
// carry remote text in its Waitmsg, so retain the numeric status instead
// of exposing the original error anywhere in the returned tree.
func sshCause(err error) error {
	if err == nil {
		return nil
	}
	var causes []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, syscall.ECONNRESET} {
		if errors.Is(err, marker) {
			causes = append(causes, marker)
		}
	}
	if errors.Is(err, io.ErrShortWrite) {
		causes = append(causes, sshFact{cause: io.ErrShortWrite, text: "the SSH write was incomplete"})
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		if exit.ExitStatus() >= 0 {
			causes = append(causes, safeExitStatus(exit.ExitStatus()))
		}
		if exit.Signal() != "" {
			causes = append(causes, devmsg.Own("the SSH command ended by signal"))
		}
	}
	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) {
		causes = append(causes, sshFact{cause: &ssh.ExitMissingError{}, text: "the SSH exit status was not received"})
	}
	if hasSSHTimeout(err) && !errors.Is(err, context.DeadlineExceeded) {
		causes = append(causes, safeSSHTimeout{})
	}
	if len(causes) == 0 {
		return devmsg.Own("SSH operation did not complete")
	}
	return errors.Join(causes...)
}

func commandCause(ctx context.Context, err error) error {
	return errors.Join(sshCause(err), ctx.Err())
}

// sshFact preserves a safe typed cause whose generic formatter might
// otherwise imply that the device refused the request.
type sshFact struct {
	cause error
	text  string
}

func (e sshFact) Error() string     { return e.text }
func (e sshFact) SafeError() string { return e.text }
func (e sshFact) Unwrap() error     { return e.cause }

type sshRefusal struct {
	op    string
	cause error
}

func (e sshRefusal) Error() string     { return e.op + ": " + devmsg.Safe(e.cause) }
func (e sshRefusal) SafeError() string { return e.Error() }
func (e sshRefusal) Unwrap() error     { return e.cause }
func (e sshRefusal) DeviceRefused()    {}

// sshNote combines an already safe provider error with fixed local text,
// keeping useful lock/recovery guidance through devmsg.Safe as well.
type sshNote struct {
	cause error
	note  string
}

func (e sshNote) Error() string {
	if e.cause == nil {
		return e.note
	}
	return e.cause.Error() + "; " + e.note
}
func (e sshNote) SafeError() string { return e.Error() }
func (e sshNote) Unwrap() error     { return e.cause }

// prepublicationError marks an explicitly completed refusal before any
// active write, even if later staging cleanup loses its response. An
// incomplete command cannot provide the same positive evidence.
func prepublicationError(op string, raw, cause error) error {
	if completedSSHCommand(raw) {
		return sshRefusal{op: op, cause: cause}
	}
	return devmsg.Upload(op, cause)
}

// withLateContext keeps the primary disposition and recovery guidance if
// the controller's context changed after the original diagnostic was built.
func withLateContext(err, cause error) error {
	joined := errors.Join(err, cause)
	if errors.Is(err, certpush.ErrOutcomeUnknown) {
		return sshFact{cause: joined, text: devmsg.Safe(err) + "; " + devmsg.Safe(cause)}
	}
	if errors.Is(err, certpush.ErrInstallCleanupIncomplete) {
		return devmsg.CleanupIncomplete("ssh: cleanup requires inspection; "+lockedNote, joined)
	}
	return joined
}
