package truenas

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTrueNASJobBudgetCoversRequestsAndPollPauses(t *testing.T) {
	for _, api := range []string{APIREST, APIWebSocket} {
		for _, tc := range []struct {
			name          string
			block, cancel bool
		}{
			{name: "blocked poll", block: true},
			{name: "long pause"},
			{name: "caller canceled", block: true, cancel: true},
		} {
			t.Run(api+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
				defer cancel()
				started := make(chan struct{}, 1)
				release := make(chan struct{})
				defer close(release)
				var srv *httptest.Server
				var f *fakeRPC
				var switched atomic.Bool
				if api == APIWebSocket {
					f = &fakeRPC{running: true, jobPollStarted: started}
					if tc.block {
						f.jobPollHold = release
					}
					srv = newRPCServer(t, f)
				} else {
					srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						switch r.URL.Path {
						case "/api/v2.0/certificate":
							_, _ = io.WriteString(w, "42")
						case "/api/v2.0/core/get_jobs":
							select {
							case started <- struct{}{}:
							default:
							}
							if tc.block {
								<-r.Context().Done()
								return
							}
							_, _ = io.WriteString(w, `[{"id":42,"state":"RUNNING"}]`)
						default:
							switched.Store(true)
							w.WriteHeader(http.StatusNotFound)
						}
					}))
					defer srv.Close()
				}
				if tc.cancel {
					done := make(chan struct{})
					go func() {
						defer close(done)
						select {
						case <-started:
							cancel()
						case <-ctx.Done():
						}
					}()
					defer func() { cancel(); <-done }()
				}
				d, err := New(Config{BaseURL: srv.URL, API: api, APIKey: "key", Insecure: true,
					JobTimeout: 180 * time.Millisecond, pollEvery: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				err = d.Install(ctx, wsCert)
				if time.Since(start) > time.Second {
					t.Error("job ignored the poll budget")
				}
				want := context.DeadlineExceeded
				if tc.cancel {
					want = context.Canceled
				}
				if !errors.Is(err, want) || (!tc.cancel && !strings.Contains(err.Error(), "not finished after 180ms")) {
					t.Fatalf("unexpected job outcome: %v", err)
				}
				if !tc.cancel {
					select {
					case <-started:
					default:
						t.Fatal("fixture never received a poll")
					}
				}
				if switched.Load() || (f != nil && f.ui != 0) {
					t.Fatal("unfinished import changed the UI binding")
				}
			})
		}
	}
}

func TestCleanupReconnectsAfterWebSocketDeleteJobTimeout(t *testing.T) {
	f := &fakeRPC{slowDelete: 5, extra: []map[string]any{
		{"id": 8, "name": "certpush-20261202000000"},
	}}
	srv := newRPCServer(t, f)
	d, err := New(Config{BaseURL: srv.URL, API: APIWebSocket, APIKey: "key", Insecure: true, Cleanup: true,
		JobTimeout: 180 * time.Millisecond, pollEvery: time.Second, served: servedAtOnce})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(t.Context(), wsCert); err != nil {
		t.Fatal(err)
	}
	if f.conns.Load() != 3 || !slices.Equal(f.deleted, []float64{5, 8}) {
		t.Fatalf("cleanup did not continue on a fresh connection: connections=%d deletes=%v", f.conns.Load(), f.deleted)
	}
}
