package truenas

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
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
								// A canceled poll has no HTTP reply.
								panic(http.ErrAbortHandler)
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

func TestCleanupStopsAfterWebSocketDeleteJobTimeout(t *testing.T) {
	f := &fakeRPC{slowDelete: 5, extra: []map[string]any{
		{"id": 8, "name": "certpush-20261202000000"},
	}}
	srv := newRPCServer(t, f)
	d, err := New(Config{BaseURL: srv.URL, API: APIWebSocket, APIKey: "key", Insecure: true, Cleanup: true,
		JobTimeout: 180 * time.Millisecond, pollEvery: time.Second, served: servedAtOnce})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(t.Context(), wsCert); !errors.Is(err, certpush.ErrInstallCleanupIncomplete) {
		t.Fatal(err)
	}
	if f.conns.Load() != 2 || !slices.Equal(f.deleted, []float64{5}) {
		t.Fatalf("cleanup continued after an uncertain delete: connections=%d deletes=%v", f.conns.Load(), f.deleted)
	}
}

type jobPollTransport func(*http.Request) (*http.Response, error)

func (f jobPollTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type jobPollBody struct {
	io.Reader
	onClose func()
}

func (b jobPollBody) Close() error {
	if b.onClose != nil {
		b.onClose()
	}
	return nil
}

func TestRESTJobReplyReadBeforeCancellation(t *testing.T) {
	for _, tc := range []struct {
		state      string
		status     int
		wantCancel bool
	}{
		{"FAILED", http.StatusOK, false},
		{"ABORTED", http.StatusOK, false},
		{"RUNNING", http.StatusOK, true},
		{"SUCCESS", http.StatusOK, true},
		{"", http.StatusForbidden, false},
		{"", http.StatusBadGateway, true},
	} {
		t.Run(fmt.Sprintf("%d/%s", tc.status, tc.state), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			polls := 0
			client := &http.Client{Transport: jobPollTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/api/v2.0/certificate":
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("42"))}, nil
				case "/api/v2.0/core/get_jobs":
					polls++
					body := fmt.Sprintf(`[{"id":42,"state":%q,"error":"fixture reason"}]`, tc.state)
					return &http.Response{StatusCode: tc.status, Body: jobPollBody{strings.NewReader(body), cancel}}, nil
				default:
					t.Fatalf("incomplete import reached %s", r.URL.Path)
					return nil, nil
				}
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", API: APIREST, APIKey: "fixture", HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, wsCert)
			if polls != 1 || err == nil || errors.Is(err, context.Canceled) != tc.wantCancel {
				t.Fatalf("polls=%d, outcome=%v", polls, err)
			}
			if !tc.wantCancel {
				if tc.status != http.StatusOK {
					var status *httpx.StatusError
					if !errors.As(err, &status) || status.Code != tc.status {
						t.Fatalf("missing HTTP reply: %v", err)
					}
				} else {
					var refused interface{ DeviceRefused() }
					if !strings.Contains(err.Error(), "job 42 "+strings.ToLower(tc.state)) || !errors.As(err, &refused) {
						t.Fatalf("missing terminal job refusal: %v", err)
					}
				}
				if strings.Contains(err.Error(), "fixture reason") {
					t.Fatalf("unredacted reply: %v", err)
				}
			}
		})
	}
}

func TestDecodedWebSocketJobReplySurvivesJobDeadline(t *testing.T) {
	parent := t.Context()
	job, cancel := context.WithDeadline(parent, time.Now().Add(-time.Second))
	defer cancel()
	refusal := &rpcError{Code: -32001, Message: "fixture refusal"}
	for _, tc := range []struct {
		state string
		err   error
		want  string
	}{
		{"FAILED", nil, "job 42 failed"},
		{"ABORTED", nil, "job 42 aborted"},
		{"", refusal, refusal.SafeError()},
		{"RUNNING", nil, ""},
		{"", io.EOF, ""},
	} {
		err := jobPollResult(parent, job, 42, "RUNNING", time.Second, tc.state, "", tc.err)
		if tc.want == "" {
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected deadline, got %v", err)
			}
		} else {
			var refused interface{ DeviceRefused() }
			if err == nil || !strings.Contains(err.Error(), tc.want) || (tc.err != nil && !errors.Is(err, tc.err)) || !errors.As(err, &refused) {
				t.Fatalf("expected definitive %s, got %v", tc.want, err)
			}
		}
	}
}
