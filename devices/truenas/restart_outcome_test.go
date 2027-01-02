package truenas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

func TestRESTRestartOutcome(t *testing.T) {
	for _, tc := range []struct {
		name                                    string
		cleanup, verify, wantError, wantUnknown bool
	}{
		{name: "refusal with cleanup off", wantError: true},
		{name: "refusal with contradictory body", wantError: true, wantUnknown: true},
		{name: "refusal cannot reach cleanup", cleanup: true, wantError: true},
		{name: "refusal with truncated body", wantError: true, wantUnknown: true},
		{name: "dropped before response headers", verify: true},
		{name: "dropped reply exact leaf", verify: true},
		{name: "dropped reply old leaf", verify: true, cleanup: true, wantError: true, wantUnknown: true},
		{name: "canceled request", cleanup: true, wantError: true, wantUnknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var restart, cleanup atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST /api/v2.0/certificate":
					_, _ = io.WriteString(w, "42")
				case "GET /api/v2.0/core/get_jobs":
					_, _ = io.WriteString(w, `[{"id":42,"state":"SUCCESS"}]`)
				case "GET /api/v2.0/certificate":
					if r.URL.Query().Get("name") == "" {
						cleanup.Add(1)
					}
					_, _ = fmt.Fprintf(w, `[{"id":7,"name":%q}]`, r.URL.Query().Get("name"))
				case "PUT /api/v2.0/system/general":
					_, _ = io.WriteString(w, "{}")
				case "GET /api/v2.0/system/general/ui_restart":
					restart.Add(1)
					switch {
					case tc.name == "refusal with truncated body":
						w.Header().Set("Content-Length", "50")
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, "fixture private restart reply")
					case tc.name == "dropped before response headers":
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.Close()
					case tc.name == "refusal with contradictory body":
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"success":true}`)
					case strings.HasPrefix(tc.name, "refusal"):
						http.Error(w, "fixture private restart reply", http.StatusForbidden)
					case tc.name == "canceled request":
						cancel()
						<-r.Context().Done()
						// Do not let net/http synthesize a successful empty response.
						panic(http.ErrAbortHandler)
					default:
						// A partial successful response ends before its
						// declared length, as a restarted listener might.
						w.Header().Set("Content-Length", "50")
						_, _ = io.WriteString(w, "{")
					}
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			leaf, key := testcert.SelfSigned("fixture.example.test")
			probes := 0
			d, err := New(Config{BaseURL: srv.URL, API: APIREST, APIKey: "fixture", Cleanup: tc.cleanup, Insecure: true,
				served: func(probe context.Context, want []byte) error {
					probes++
					if _, ok := probe.Deadline(); !ok || !bytes.Equal(want, leaf) {
						t.Fatal("restart recovery did not check the exact leaf with a deadline")
					}
					if tc.wantUnknown {
						return errors.New("fixture: old leaf still served")
					}
					return nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if (err != nil) != tc.wantError || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.wantUnknown {
				t.Fatalf("unexpected restart result: %v", err)
			}
			if tc.wantUnknown && tc.name != "canceled request" && tc.name != "refusal with contradictory body" && !httpx.ConnectionDropped(err) {
				t.Fatal("uncertain restart did not retain the original transport cause")
			}
			if tc.name == "canceled request" && !errors.Is(err, context.Canceled) {
				t.Fatal("restart did not preserve caller cancellation")
			}
			var status *httpx.StatusError
			if strings.HasPrefix(tc.name, "refusal") && (!errors.As(err, &status) || status.Code != http.StatusForbidden ||
				strings.Contains(err.Error(), "fixture private restart reply")) {
				t.Fatal("REST refusal was not recognizable and redacted")
			}
			if (probes != 0) != tc.verify || restart.Load() != 1 || cleanup.Load() != 0 {
				t.Fatal("restart was retried or did the wrong verification or cleanup")
			}
		})
	}
}

func TestWebSocketRestartRefusal(t *testing.T) {
	f := &fakeRPC{restartRefused: true}
	srv := newRPCServer(t, f)
	d, err := New(Config{BaseURL: srv.URL, API: APIWebSocket, APIKey: "key", Insecure: true, served: func(context.Context, []byte) error {
		t.Fatal("explicit refusal should not trigger verification")
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("fixture.example.test")
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	var refusal *rpcError
	if !errors.As(err, &refusal) || refusal.Code != -32602 || strings.Contains(err.Error(), "fixture private restart reply") {
		t.Fatalf("JSON-RPC refusal was not recognizable and redacted: %v", err)
	}
}

func TestWebSocketInterruptedRestartVerificationAndParentDeadline(t *testing.T) {
	for _, name := range []string{"exact leaf", "old leaf", "parent deadline after matching probe"} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRPC{restartDrop: true}
			srv := newRPCServer(t, f)
			leaf, key := testcert.SelfSigned("fixture.example.test")
			ctx := t.Context()
			if name == "parent deadline after matching probe" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Second)
				defer cancel()
			}
			probes := 0
			d, err := New(Config{BaseURL: srv.URL, API: APIWebSocket, APIKey: "key", Insecure: true,
				served: func(probe context.Context, want []byte) error {
					probes++
					if !bytes.Equal(want, leaf) {
						t.Fatal("incorrect leaf was checked")
					}
					switch name {
					case "old leaf":
						return errors.New("fixture old leaf")
					case "parent deadline after matching probe":
						<-probe.Done() // Verify can accept matching observations at this point.
					}
					return nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if probes != 1 || (err != nil) != (name != "exact leaf") ||
				errors.Is(err, certpush.ErrOutcomeUnknown) != (name != "exact leaf") ||
				errors.Is(err, context.DeadlineExceeded) != (name == "parent deadline after matching probe") {
				t.Fatalf("unexpected interruption result: probes=%d, err=%v", probes, err)
			}
		})
	}
}

type restartReplyBackend struct {
	backend
	reply    error
	cancel   context.CancelFunc
	restarts int
}

func (*restartReplyBackend) importCert(context.Context, string, []byte, []byte) (int, error) {
	return 7, nil
}
func (*restartReplyBackend) setUICert(context.Context, int) error { return nil }
func (b *restartReplyBackend) restartUI(context.Context) error {
	b.restarts++
	b.cancel()
	return b.reply
}

func TestRestartReplySurvivesParentCancellation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reply   error
		unknown bool
	}{
		{"REST refusal", &httpx.StatusError{Code: http.StatusForbidden, Body: "fixture private"}, false},
		{"JSON-RPC refusal", &rpcError{Code: -32001, Message: "fixture private"}, false},
		{"gateway ambiguity", &httpx.StatusError{Code: http.StatusBadGateway}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			b := &restartReplyBackend{reply: tc.reply, cancel: cancel}
			d, err := New(Config{BaseURL: "https://fixture.example.test", API: APIREST, APIKey: "fixture", Cleanup: true,
				served: func(context.Context, []byte) error { t.Fatal("unexpected probe"); return nil }})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("fixture.example.test")
			err = d.install(ctx, b, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if b.restarts != 1 || !errors.Is(err, tc.reply) || errors.Is(err, context.Canceled) != tc.unknown ||
				errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || strings.Contains(err.Error(), "fixture private") {
				t.Fatalf("incorrect restart outcome: %v", err)
			}
			if _, rpc := tc.reply.(*rpcError); rpc {
				var refusal interface{ DeviceRefused() }
				if !errors.As(err, &refusal) {
					t.Fatal("missing definite refusal marker")
				}
			}
		})
	}
}
