package sshdev

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

func TestSSHInstallOperationBudget(t *testing.T) {
	for _, tc := range []struct {
		name           string
		upload, cancel bool
	}{
		{name: "reload"},
		{name: "blocked upload", upload: true},
		{name: "caller cancellation", cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			release := make(chan struct{})
			defer close(release)
			entered := make(chan struct{}, 1)
			const reload = "fixture-reload"
			srv.HoldExec = func(cmd string) <-chan struct{} {
				if (tc.upload && strings.HasPrefix(cmd, "umask 077 && cat > ")) || (!tc.upload && cmd == reload) {
					entered <- struct{}{}
					return release
				}
				return nil
			}
			device, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
				CertPath: "/fixture/cert", KeyPath: "/fixture/key", ReloadCmd: reload, OperationTimeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cancelDone := make(chan struct{})
			if tc.cancel {
				go func() {
					defer close(cancelDone)
					select {
					case <-entered:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			const sentinel = "fixture-private-material"
			key := []byte(sentinel)
			if tc.upload {
				// More than an SSH channel window: the writer must wait
				// because the fixture does not consume the request body.
				key = bytes.Repeat(key, 200000)
			}
			start := time.Now()
			err = device.Install(ctx, certpush.Certificate{CertPEM: []byte("fixture certificate"), KeyPEM: key})
			want := context.DeadlineExceeded
			if tc.cancel {
				<-cancelDone
				want = context.Canceled
			} else {
				select {
				case <-entered:
				default:
					t.Fatal("the fixture never reached the stalled operation")
				}
			}
			if !errors.Is(err, want) || time.Since(start) >= 4*time.Second {
				t.Fatalf("bounded install should end promptly with %v, got %v", want, err)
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

func TestSSHReloadRefusalRemainsDefiniteDuringTimedOutRecovery(t *testing.T) {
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
			// The first rollback consumes the operation budget; the
			// separate recovery connection answers normally.
			return release
		}
		return nil
	}
	d, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/fixture/cert", KeyPath: "/fixture/key", ReloadCmd: reload, OperationTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: []byte("fixture certificate"), KeyPEM: []byte("fixture key")})
	var refused *ssh.ExitError
	if !firstRollback.Load() || !errors.As(err, &refused) || refused.ExitStatus() != 17 ||
		errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "fixture-secret-marker") {
		t.Fatalf("definite refusal was lost or exposed after recovery: %v", err)
	}
}
