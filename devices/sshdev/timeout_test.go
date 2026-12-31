package sshdev

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// The operation budget starts before handshake and uploads. Leave scheduling
// headroom, and run these independent fixtures concurrently to cap test time.
const fixtureSSHOperationBudget = 3 * time.Second
const fixtureSSHOuterGuard = 8 * time.Second

func TestSSHInstallOperationBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		upload, cancel bool
	}{
		{name: "reload"},
		{name: "blocked upload", upload: true},
		{name: "caller cancellation", cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := sshxtest.Start(t)
			release := make(chan struct{})
			defer close(release)
			entered := make(chan struct{}, 1)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const reload = "fixture-reload"
			srv.HoldExec = func(cmd string) <-chan struct{} {
				if (tc.upload && strings.HasPrefix(cmd, "umask 077 && cat > ")) || (!tc.upload && cmd == reload) {
					entered <- struct{}{}
					if tc.cancel {
						cancel()
					}
					return release
				}
				return nil
			}
			device, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
				CertPath: "/fixture/cert", KeyPath: "/fixture/key", ReloadCmd: reload, OperationTimeout: fixtureSSHOperationBudget})
			if err != nil {
				t.Fatal(err)
			}
			guard := time.NewTimer(fixtureSSHOuterGuard)
			defer guard.Stop()
			const sentinel = "fixture-private-material"
			key := []byte(sentinel)
			if tc.upload {
				// More than an SSH channel window: the writer must wait
				// because the fixture does not consume the request body.
				key = bytes.Repeat(key, 200000)
			}
			result := make(chan error, 1)
			go func() {
				result <- device.Install(ctx, certpush.Certificate{CertPEM: []byte("fixture certificate"), KeyPEM: key})
			}()
			want := context.DeadlineExceeded
			if tc.cancel {
				want = context.Canceled
			}
			select {
			case err = <-result:
			case <-guard.C:
				t.Fatal("install did not stop after its budget or cancellation")
			}
			select {
			case <-entered:
			default:
				t.Fatalf("install ended before reaching the stalled fixture: %v", err)
			}
			if !errors.Is(err, want) {
				t.Fatalf("bounded install should return %v, got %v", want, err)
			}
			if strings.Contains(err.Error(), sentinel) {
				t.Fatal("error included synthetic private material")
			}
		})
	}
}

func TestSSHOperationTimeoutSetting(t *testing.T) {
	t.Setenv(EnvHost, "host.example.test")
	t.Setenv(EnvUser, "fixture")
	t.Setenv(EnvPassword, "fixture-password")
	t.Setenv(EnvCertPath, "/fixture/cert")
	t.Setenv(EnvKeyPath, "/fixture/key")
	t.Setenv(EnvOperationTimeout, "21s")
	c, err := ConfigFromEnv()
	if err != nil || c.OperationTimeout != 21*time.Second {
		t.Fatal("generic SSH config did not apply the configured budget")
	}
	c, err = PresetConfigFromEnv("openwrt")
	if err != nil || c.OperationTimeout != 21*time.Second {
		t.Fatal("preset config did not apply the configured budget")
	}
	t.Setenv(EnvOperationTimeout, "-1s")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("negative budget accepted")
	}
}

func TestSSHReloadRefusalDuringTimedOutRecoveryIsUnknown(t *testing.T) {
	t.Parallel()
	srv := sshxtest.Start(t)
	release := make(chan struct{})
	defer close(release)
	const reload = "fixture-reload"
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if cmd == reload {
			return "fixture-secret-marker", 17
		}
		return "", 0
	}
	var firstRollback atomic.Bool
	srv.HoldExec = func(cmd string) <-chan struct{} {
		if strings.HasPrefix(cmd, "(r=0; ") && firstRollback.CompareAndSwap(false, true) {
			// The rollback consumes the budget; it must not be retried.
			return release
		}
		return nil
	}
	d, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/fixture/cert", KeyPath: "/fixture/key", ReloadCmd: reload, OperationTimeout: fixtureSSHOperationBudget})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- d.Install(ctx, certpush.Certificate{CertPEM: []byte("fixture certificate"), KeyPEM: []byte("fixture key")})
	}()
	select {
	case err = <-result:
	case <-time.After(fixtureSSHOuterGuard):
		t.Fatal("stalled rollback did not stop after the operation budget")
	}
	var status devmsg.ExitStatuser
	var refusal interface{ DeviceRefused() }
	if !firstRollback.Load() || !errors.As(err, &status) || status.ExitStatus() != 17 || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refusal) {
		t.Fatalf("lost unknown/primary-refusal/deadline classification: %v", err)
	}
	assertSSHErrorTreeSafe(t, err, "fixture-secret-marker")
}

func TestSSHStagingRefusalDuringTimedOutCleanupIsDefinite(t *testing.T) {
	t.Parallel()
	srv := sshxtest.Start(t)
	release := make(chan struct{})
	defer close(release)
	var cleanupEntered atomic.Bool
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if isUpload(cmd) {
			return "fixture-private-refusal", 17
		}
		return "", 0
	}
	srv.HoldExec = func(cmd string) <-chan struct{} {
		if isLockCommand(cmd) && strings.HasPrefix(cmd, "[ -d ") {
			cleanupEntered.Store(true)
			return release
		}
		return nil
	}
	d, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/fixture/cert", KeyPath: "/fixture/key", ReloadCmd: "fixture-reload", OperationTimeout: fixtureSSHOperationBudget})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- d.Install(t.Context(), newPair) }()
	select {
	case err = <-result:
	case <-time.After(fixtureSSHOuterGuard):
		t.Fatal("stalled staging cleanup did not stop at the budget")
	}
	var status devmsg.ExitStatuser
	var refusal interface{ DeviceRefused() }
	if !cleanupEntered.Load() || !errors.As(err, &status) || status.ExitStatus() != 17 ||
		!errors.As(err, &refusal) || !errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, certpush.ErrOutcomeUnknown) || errors.Is(err, certpush.ErrInstallCleanupIncomplete) {
		t.Fatalf("prepublication refusal or cleanup deadline lost: %v", err)
	}
	for _, call := range srv.Execs() {
		if !isLockCommand(call.Cmd) && !isUpload(call.Cmd) && call.Cmd != checkRecoveryCopies([]string{"/fixture/key", "/fixture/cert"}) {
			t.Fatal("active write, rollback, or reload attempted after staging refusal")
		}
	}
	assertSSHErrorTreeSafe(t, err, "fixture-private-refusal")
}
