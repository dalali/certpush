package traefik

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
)

func checkPrepublishError(t *testing.T, err error, operation string, marker error, status int, missing bool) {
	t.Helper()
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal("prepublication failure must not claim an uncertain live installation")
	}
	if !strings.Contains(err.Error(), operation) || !strings.Contains(devmsg.Safe(err), operation) {
		t.Fatal("lost safe stage diagnostic")
	}
	if marker != nil && !errors.Is(err, marker) {
		t.Fatal("lost safe error marker")
	}
	if status != 0 {
		var exit devmsg.ExitStatuser
		if !errors.As(err, &exit) || exit.ExitStatus() != status {
			t.Fatal("lost numeric exit status")
		}
	}
	if missing {
		var exit *ssh.ExitMissingError
		if !errors.As(err, &exit) {
			t.Fatal("lost missing exit marker")
		}
	}
	for _, secret := range []string{"synthetic-private-content", "/watched/", "/data/certs/", "synthetic private command"} {
		if strings.Contains(err.Error(), secret) || strings.Contains(devmsg.Safe(err), secret) {
			t.Fatal("remote output, path or command leaked")
		}
	}
	var rawRun *sshx.RunError
	var rawExit *ssh.ExitError
	var rawNet *net.OpError
	if errors.As(err, &rawRun) || errors.As(err, &rawExit) || errors.As(err, &rawNet) {
		t.Fatal("raw SSH or transport error retained")
	}
}

func TestInstallPrepublishCommandOutcome(t *testing.T) {
	leaf, key := testcert.SelfSigned("proxy.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, stage := range []string{"ownership", "mkdir"} {
		for _, failure := range []string{"exit", "drop", "missing", "cancel"} {
			t.Run(stage+"/"+failure, func(t *testing.T) {
				s := sshxtest.Start(t)
				d, err := New(testConfig(t, s))
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				match := func(cmd string) bool {
					return stage == "ownership" && strings.Contains(cmd, "head -c ") ||
						stage == "mkdir" && strings.HasPrefix(cmd, "umask 077; mkdir ")
				}
				if failure == "missing" {
					s.HoldExec = func(cmd string) <-chan struct{} {
						if match(cmd) {
							ch := make(chan struct{})
							close(ch)
							return ch
						}
						return nil
					}
				}
				s.OnExec = func(cmd, _ string) (string, uint32) {
					if match(cmd) {
						switch failure {
						case "exit":
							return "synthetic-private-content", 7
						case "drop":
							return sshxtest.Drop, 0
						case "cancel":
							cancel()
							return sshxtest.Drop, 0
						}
					}
					return "", 0
				}
				uploads := 0
				d.upload = func(*ssh.Client, string, []byte, os.FileMode) error {
					uploads++
					return errors.New("unexpected upload")
				}
				err = d.Install(ctx, cert)
				operation := "configuration target"
				wantTrace := 1
				if stage == "mkdir" {
					operation, wantTrace = "create staged certificate directory", 2
				}
				var marker error
				if failure == "cancel" {
					marker = context.Canceled
				}
				status := 0
				if failure == "exit" {
					status = 7
				}
				// A transport drop may materialize as EOF or a missing
				// command exit status, depending on SSH shutdown timing.
				checkPrepublishError(t, err, operation, marker, status, failure == "missing")
				if failure == "drop" {
					var missing *ssh.ExitMissingError
					if !errors.Is(err, io.EOF) && !errors.As(err, &missing) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, syscall.ECONNRESET) {
						t.Fatal("lost transport failure classification")
					}
				}
				if failure == "missing" {
					wantTrace-- // held exec request is not recorded by the fixture
				}
				if uploads != 0 || len(s.Execs()) != wantTrace {
					t.Fatal("command failure triggered additional staging, publishing or cleanup")
				}
			})
		}
	}
}

func TestInstallPrepublishUploadOutcome(t *testing.T) {
	leaf, key := testcert.SelfSigned("proxy.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for i, operation := range []string{"stage certificate chain", "stage private key", "stage dynamic configuration"} {
		for _, tc := range []struct {
			name   string
			cause  error
			cancel bool
		}{
			{"EOF", io.EOF, false},
			{"reset", syscall.ECONNRESET, false},
			{"deadline", context.DeadlineExceeded, false},
			{"missing", &ssh.ExitMissingError{}, false},
			{"caller", io.EOF, true},
			{"refusal", errors.New("synthetic-private-content"), false},
		} {
			t.Run(operation+"/"+tc.name, func(t *testing.T) {
				s := sshxtest.Start(t)
				d, err := New(testConfig(t, s))
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				uploads := 0
				d.upload = func(client *ssh.Client, file string, data []byte, mode os.FileMode) error {
					n := uploads
					uploads++
					if n == i {
						if tc.cancel {
							cancel()
						}
						return &sshx.RunError{Cmd: "synthetic private command", Output: "synthetic-private-content", Err: fmt.Errorf("synthetic-private-content: %w", tc.cause)}
					}
					return sshx.SCPUpload(client, file, data, mode)
				}
				err = d.Install(ctx, cert)
				var marker error
				switch tc.name {
				case "EOF", "reset", "deadline", "caller":
					marker = tc.cause
				}
				checkPrepublishError(t, err, operation, marker, 0, tc.name == "missing")
				if tc.cancel && !errors.Is(err, context.Canceled) {
					t.Fatal("lost caller cancellation beside transport marker")
				}
				trace := s.Execs()
				if uploads != i+1 || len(trace) != 3 || !strings.HasPrefix(trace[2].Cmd, "rm -f ") {
					t.Fatal("upload failure must only trigger existing aborted-generation cleanup")
				}
			})
		}
	}
}

func TestInstallSCPRefusalRemainsPrepublishFailure(t *testing.T) {
	s := sshxtest.Start(t)
	s.RefuseSCP = "synthetic-private-content"
	d, err := New(testConfig(t, s))
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("proxy.example.test")
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	checkPrepublishError(t, err, "stage certificate chain", nil, 0, false)
	trace := s.Execs()
	if len(trace) != 3 || !strings.HasPrefix(trace[2].Cmd, "rm -f ") {
		t.Fatal("explicit staging refusal must not publish")
	}
}

func TestInstallCancellationBetweenStagingUploads(t *testing.T) {
	leaf, key := testcert.SelfSigned("proxy.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, stopAfter := range []int{1, 2} {
		t.Run(fmt.Sprint(stopAfter), func(t *testing.T) {
			s := sshxtest.Start(t)
			d, err := New(testConfig(t, s))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			uploads := 0
			d.upload = func(client *ssh.Client, file string, data []byte, mode os.FileMode) error {
				uploads++
				err := sshx.SCPUpload(client, file, data, mode)
				if uploads == stopAfter && err == nil {
					cancel()
				}
				return err
			}
			err = d.Install(ctx, cert)
			if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatal("expected definite caller stop before publication")
			}
			trace := s.Execs()
			if uploads != stopAfter || len(trace) != 3 || !strings.HasPrefix(trace[2].Cmd, "rm -f ") {
				t.Fatal("caller stop must skip remaining uploads and clean existing aborted generation")
			}
		})
	}
}
