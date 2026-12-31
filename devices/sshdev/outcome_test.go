package sshdev

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
)

func TestSSHPrepublicationDiagnosticsDoNotInventRefusal(t *testing.T) {
	const private = "fixture-private-remote-text"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"opaque", errors.New(private), "SSH operation did not complete"},
		{"short write", fmt.Errorf("%s: %w", private, io.ErrShortWrite), "the SSH write was incomplete"},
		{"missing exit", fmt.Errorf("%s: %w", private, &ssh.ExitMissingError{}), "the SSH exit status was not received"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := devmsg.Upload("ssh: staging", commandCause(t.Context(), tc.err))
			text := devmsg.Safe(err)
			if !strings.Contains(text, tc.want) || strings.Contains(text, "refused") {
				t.Fatalf("unexpected diagnostic: %v", err)
			}
			assertSSHErrorTreeSafe(t, err, private)
			if tc.name == "short write" && !errors.Is(err, io.ErrShortWrite) {
				t.Fatal("short write marker missing")
			}
			if tc.name == "missing exit" {
				var missing *ssh.ExitMissingError
				if !errors.As(err, &missing) {
					t.Fatal("missing exit marker lost")
				}
			}
		})
	}
}

func TestSSHLateCancellationKeepsDispositionAndRecoveryGuidance(t *testing.T) {
	for _, tc := range []struct {
		marker error
		err    error
	}{
		{certpush.ErrOutcomeUnknown, sshNote{cause: devmsg.OutcomeUnknown("ssh: reload", io.EOF), note: lockedNote}},
		{certpush.ErrInstallCleanupIncomplete, devmsg.CleanupIncomplete("ssh: cleanup; "+lockedNote, io.EOF)},
	} {
		err := withLateContext(tc.err, context.Canceled)
		if !errors.Is(err, tc.marker) || !errors.Is(err, context.Canceled) || !errors.Is(err, io.EOF) ||
			!strings.Contains(devmsg.Safe(err), lockedNote) {
			t.Fatalf("late cancellation lost safe recovery guidance or disposition: %v", err)
		}
	}
}
