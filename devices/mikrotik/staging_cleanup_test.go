package mikrotik

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"golang.org/x/crypto/ssh"
)

func TestStagingCleanupReconnectsAfterCancelAndDrop(t *testing.T) {
	for _, cancelRun := range []bool{true, false} {
		t.Run(fmt.Sprintf("cancel=%t", cancelRun), func(t *testing.T) {
			srv := sshxtest.Start(t)
			d := newDev(t, srv, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var first atomic.Pointer[ssh.Client]
			var dials int
			open := func(c context.Context, cfg sshx.Config) (*ssh.Client, error) {
				dials++
				if dials > 1 {
					deadline, ok := c.Deadline()
					if !ok || time.Until(deadline) > stagingCleanupTimeout || c.Err() != nil {
						t.Fatal("cleanup must get a fresh bounded context")
					}
				}
				conn, err := sshx.Dial(c, cfg)
				if dials == 1 && err == nil {
					first.Store(conn)
				}
				return conn, err
			}
			router(srv, func(cmd string) (string, bool) {
				if !strings.HasPrefix(cmd, "/certificate import") {
					return "", false
				}
				stage := importStage(cmd)
				if _, ok := srv.File(stage + ".key"); !ok {
					t.Error("test did not reach the staged private key")
				}
				if cancelRun {
					cancel()
				}
				_ = first.Load().Close()
				return "", true
			})
			err := d.install(ctx, certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte("synthetic private key")}, open)
			if err == nil || (cancelRun && !errors.Is(err, context.Canceled)) {
				t.Fatalf("wanted the original interruption, got %v", err)
			}
			if strings.Contains(err.Error(), "cleanup not confirmed") || dials != 2 {
				t.Fatal("wanted one successful cleanup session")
			}
			stage := testStage(t, srv)
			e := srv.Execs()
			if len(e) != 2 || e[1].Cmd != stagingCleanupCmd([]string{stage + ".crt", stage + ".key"}) {
				t.Fatal("cleanup must only remove this run's staged targets")
			}
		})
	}
}

func TestUnconfirmedCleanupIsReportedWithoutRouterText(t *testing.T) {
	for _, refused := range []bool{false, true} {
		t.Run(fmt.Sprintf("refused=%t", refused), func(t *testing.T) {
			srv := sshxtest.Start(t)
			d := newDev(t, srv, false)
			router(srv, func(cmd string) (string, bool) {
				if !strings.Contains(cmd, "/file remove $id") {
					return "", false
				}
				if refused {
					return "failure: synthetic-router-text", true
				}
				return "", true // no positive read-back
			})
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte("synthetic key")})
			stage := testStage(t, srv)
			if err == nil || !strings.Contains(err.Error(), "staging cleanup not confirmed") ||
				!strings.Contains(err.Error(), stage+".key") || strings.Contains(err.Error(), "synthetic-router-text") {
				t.Fatal("expected a fixed warning containing the exact staged filenames")
			}
		})
	}
}
