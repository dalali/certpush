package sonicwall

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/httpx"
)

func TestConfirmedCommitSettlesBeforeSingleLogout(t *testing.T) {
	for _, lostLogout := range []bool{false, true} {
		name := "delayed normal renewal"
		if lostLogout {
			name = "genuinely lost logout"
		}
		t.Run(name, func(t *testing.T) {
			e := devtest.Start(t, "sonicwall", fakedev.Options{Variant: "7.3", RestartTime: 800 * time.Millisecond})
			_ = e
			cfg, err := ConfigFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			cfg.settle = 5 * time.Second
			cfg.logoutWait = 3 * time.Second
			c := devtest.Issue(true)
			want := leafOf(t, c)
			var d *Device
			client := httpx.Client(true) // synthetic loopback endpoint
			base := client.Transport
			var logoutAttempts atomic.Int32
			client.Transport = sonicBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				select {
				case <-r.Context().Done():
					return nil, r.Context().Err()
				case <-time.After(100 * time.Millisecond):
				}
				if r.Method == http.MethodDelete && r.URL.Path == "/api/sonicos/auth" {
					logoutAttempts.Add(1)
					if lostLogout {
						// Even after the new leaf is served, loss of an
						// already-dispatched logout is not evidence that
						// the original session terminated.
						return nil, io.ErrUnexpectedEOF
					}
					// Model a logout crossing the listener transition:
					// a request sent before the new leaf is served can
					// lose its response. The fault is deterministic,
					// rather than relying on scheduler timing.
					check, cancel := context.WithTimeout(r.Context(), 100*time.Millisecond)
					got, err := certpush.Served(check, d.Address(), d.base.Hostname())
					cancel()
					if err != nil || !got.Equal(want) {
						return nil, io.ErrUnexpectedEOF
					}
				}
				return base.RoundTrip(r)
			})
			cfg.HTTPClient = client
			d, err = New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = devtest.Install(d, c)
			if lostLogout {
				if !errors.Is(err, certpush.ErrInstallCleanupIncomplete) || !strings.Contains(err.Error(), "logout not confirmed") {
					t.Fatalf("uncertain logout was hidden: %v", err)
				}
			} else if err != nil {
				t.Fatalf("confirmed normal renewal raced listener restart: %v", err)
			}
			if logoutAttempts.Load() != 1 {
				t.Fatalf("logout request attempts = %d, wanted one", logoutAttempts.Load())
			}
			devtest.Serves(t, d, c)
		})
	}
}
