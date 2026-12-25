package portainer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/httpx"
)

// An upload whose answer was lost may have worked, and the error has to show
// that: a dropped connection, a timeout or a cancel is still visible in it.
// An answer that refuses the upload has none of these.
func TestLostAnswerIsNotARefusal(t *testing.T) {
	hang := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	drop := func(w http.ResponseWriter, _ *http.Request) {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = conn.Close()
		}
	}
	timedOut := func(err error) bool {
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout()
	}
	cancelled := func(err error) bool { return errors.Is(err, context.Canceled) }
	for name, c := range map[string]struct {
		answer  http.HandlerFunc
		timeout time.Duration
		cancel  bool
		want    func(error) bool
	}{
		"dropped":   {answer: drop, want: httpx.ConnectionDropped},
		"timed out": {answer: hang, timeout: 200 * time.Millisecond, want: timedOut},
		"cancelled": {answer: hang, cancel: true, want: cancelled},
		"refused": {
			answer: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) },
			want: func(err error) bool {
				return err != nil && !httpx.ConnectionDropped(err) && !timedOut(err) && !cancelled(err)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Only once the body is read does the server see that a
				// client left.
				_, _ = io.Copy(io.Discard, r.Body)
				if c.cancel {
					cancel()
				}
				c.answer(w, r)
			}))
			defer s.Close()
			client := s.Client()
			client.Timeout = c.timeout
			d, err := New(Config{BaseURL: s.URL, APIKey: fixtureToken, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			d.settle = 100 * time.Millisecond
			if err := d.Install(ctx, certificate("panel.example.test")); !c.want(err) {
				t.Fatalf("got %v (%T)", err, err)
			}
		})
	}
}
