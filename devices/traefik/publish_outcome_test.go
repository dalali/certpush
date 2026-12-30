package traefik

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
)

// Synthetic public Install uses the existing SCP and SSH fake. Publication
// attempts retain the generation on every uncertain outcome; no additional
// rename, retry, remote readback, deletion or prune is permitted.
func TestInstallPublicationOutcome(t *testing.T) {
	leaf, key := testcert.SelfSigned("proxy.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, tc := range []struct {
		name             string
		unknown, success bool
		marker           error
	}{
		{name: "confirmed", success: true},
		{name: "nonzero", unknown: true},
		{name: "dropped", unknown: true},
		{name: "missing exit", unknown: true},
		{name: "cancel attempted", unknown: true, marker: context.Canceled},
		{name: "deadline attempted", unknown: true, marker: context.DeadlineExceeded},
		{name: "cancel before publish", marker: context.Canceled},
		{name: "initial ownership refusal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sshxtest.Start(t)
			d, err := New(testConfig(t, s))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			if tc.marker == context.DeadlineExceeded {
				cancel()
				ctx, cancel = context.WithTimeout(t.Context(), 3*time.Second)
			}
			defer cancel()
			var attempted atomic.Int32
			if tc.name == "missing exit" {
				s.HoldExec = func(cmd string) <-chan struct{} {
					if strings.Contains(cmd, " && mv -f ") {
						attempted.Add(1)
						closed := make(chan struct{})
						close(closed)
						return closed
					}
					return nil
				}
			}
			s.OnExec = func(cmd, _ string) (string, uint32) {
				switch {
				case strings.Contains(cmd, " && mv -f "):
					attempted.Add(1)
					switch tc.name {
					case "nonzero":
						return "private fixture output", 7
					case "dropped":
						return sshxtest.Drop, 0
					case "cancel attempted":
						cancel()
						return sshxtest.Drop, 0
					case "deadline attempted":
						<-ctx.Done()
						return sshxtest.Drop, 0
					default:
						return "", 0
					}
				case strings.HasPrefix(cmd, "test ! -L ") && strings.Contains(cmd, "head -c "):
					if tc.name == "initial ownership refusal" {
						return "private fixture output", 1
					}
				}
				return "", 0
			}
			var uploads []string
			d.upload = func(client *ssh.Client, file string, data []byte, mode os.FileMode) error {
				uploads = append(uploads, file)
				e := sshx.SCPUpload(client, file, data, mode)
				if tc.name == "cancel before publish" && strings.HasSuffix(file, ".tmp") && e == nil {
					cancel()
				}
				return e
			}
			err = d.Install(ctx, cert)
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Errorf("wrong disposition success=%t unknown=%t", err == nil, errors.Is(err, certpush.ErrOutcomeUnknown))
			}
			if tc.marker != nil && !errors.Is(err, tc.marker) {
				t.Error("lost caller stop marker")
			}
			if err != nil {
				for _, text := range []string{"private fixture", "/watched/", "/data/certs/", "mv -f "} {
					if strings.Contains(err.Error(), text) || strings.Contains(devmsg.Safe(err), text) {
						t.Error("remote path, command or output leaked")
					}
				}
				var run *sshx.RunError
				if errors.As(err, &run) {
					t.Error("raw SSH run error retained")
				}
			}
			if tc.name == "nonzero" {
				var status devmsg.ExitStatuser
				if !errors.As(err, &status) || status.ExitStatus() != 7 {
					t.Error("safe exit status lost")
				}
			}
			if tc.name == "missing exit" {
				var missing *ssh.ExitMissingError
				if !errors.As(err, &missing) {
					t.Error("missing exit marker lost")
				}
			}
			trace := s.Execs()
			if tc.name == "initial ownership refusal" {
				if len(trace) != 1 || attempted.Load() != 0 || len(uploads) != 0 {
					t.Fatal("ownership refusal reached staging")
				}
				return
			}
			if len(uploads) != 3 {
				t.Fatal("expected all three staging uploads")
			}
			for _, file := range uploads {
				if _, ok := s.File(file); !ok {
					t.Error("fixture staging not observed")
				}
			}
			if len(trace) < 2 || !strings.Contains(trace[0].Cmd, "head -c ") || !strings.HasPrefix(trace[1].Cmd, "umask 077; mkdir ") {
				t.Fatal("initial guarded staging sequence changed")
			}
			if tc.name == "cancel before publish" {
				if attempted.Load() != 0 || len(trace) != 3 || !strings.HasPrefix(trace[2].Cmd, "rm -f ") {
					t.Fatal("predispatch cancellation must skip publish and clean aborted generation")
				}
				return
			}
			if attempted.Load() != 1 {
				t.Fatal("expected one publication attempt")
			}
			if tc.name == "missing exit" {
				if len(trace) != 2 {
					t.Fatal("missing exit must not trigger any further exec")
				}
				return
			}
			want := 3
			if tc.success {
				want = 4
			}
			if len(trace) != want || !strings.Contains(trace[2].Cmd, " && mv -f ") {
				t.Fatal("unexpected publication trace")
			}
			if tc.success && !strings.Contains(trace[3].Cmd, "LC_ALL=C") {
				t.Error("confirmed publication did not permit existing prune")
			}
		})
	}
}
