package synology

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// The import session and envelope fields follow the existing DSM fixtures.
// Response bodies, dropped connections and redirects below are synthetic.
func TestImportReplyOutcome(t *testing.T) {
	cert := testCert()
	const privateReply = "fixture-private-reply SID1 TOK1"
	for _, tc := range []struct {
		name, body string
		status     int
		action     string
		unknown    bool
		cause      error
		want       string
	}{
		{name: "success", body: `{"success":true}`},
		{name: "other 2xx success", status: 201, body: `{"success":true,"data":{}}`},
		{name: "empty 2xx", status: 204, unknown: true},
		{name: "refusal", body: `{"success":false,"error":{"code":105}}`, want: "DSM error code 105"},
		{name: "refusal without code", body: `{"success":false}`, want: "DSM error code 0"},
		{name: "lost response", action: "drop", unknown: true, cause: io.EOF},
		{name: "truncated response", body: `{"success":true}`, action: "truncate", unknown: true, cause: io.ErrUnexpectedEOF},
		{name: "oversized response", body: `{"success":true}`, action: "oversize", unknown: true},
		{name: "invalid JSON", body: privateReply, unknown: true},
		{name: "missing success", body: `{"data":{}}`, unknown: true},
		{name: "null success", body: `{"success":null}`, unknown: true},
		{name: "conflicting success", body: `{"success":true,"error":{"code":119}}`, unknown: true},
		{name: "duplicate success false then true", body: `{"success":false,"success":true}`, unknown: true},
		{name: "duplicate success true then false", body: `{"success":true,"success":false}`, unknown: true},
		{name: "duplicate success case aliases", body: `{"Success":false,"SUCCESS":true}`, unknown: true},
		{name: "duplicate success unicode alias", body: `{"ſuccess":false,"success":true}`, unknown: true},
		{name: "duplicate success same value", body: `{"success":true,"success":true}`, unknown: true},
		{name: "duplicate error object then null", body: `{"success":true,"error":{"code":119},"error":null}`, unknown: true},
		{name: "duplicate error null then object", body: `{"success":true,"error":null,"error":{"code":119}}`, unknown: true},
		{name: "duplicate error case aliases", body: `{"success":true,"Error":{"code":119},"ERROR":null}`, unknown: true},
		{name: "duplicate error definite refusal ambiguity", body: `{"success":false,"error":{"code":119},"ERROR":{"code":105}}`, unknown: true},
		{name: "unrelated duplicate and nested fields", body: `{"success":true,"data":{"success":false,"error":{"code":119}},"data":{}}`},
		{name: "single recognized case alias", body: `{"Success":false,"ERROR":{"code":105}}`, want: "DSM error code 105"},
		{name: "single null error acknowledgement", body: `{"success":true,"error":null}`},
		{name: "server failure", status: 500, body: privateReply, unknown: true},
		{name: "gateway failure", status: 502, body: privateReply, unknown: true},
		{name: "service unavailable", status: 503, body: privateReply, unknown: true},
		{name: "gateway timeout", status: 504, body: privateReply, unknown: true},
		{name: "HTTP refusal", status: 403, body: privateReply, want: "HTTP 403"},
		{name: "redirect 302", status: 302, action: "redirect", want: "HTTP 302"},
		{name: "redirect 307", status: 307, action: "redirect", want: "HTTP 307"},
		{name: "other host redirect", status: 307, action: "redirect other", want: "HTTP 307"},
		{name: "redirect 308", status: 308, action: "redirect", want: "HTTP 308"},
		{name: "cancel after receiving import", action: "cancel", unknown: true, cause: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var imports, replays, logouts atomic.Int32
			other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				replays.Add(1)
				_, _ = io.WriteString(w, `{"success":true}`)
			}))
			defer other.Close()
			base := &fakeDSM{}
			started := make(chan struct{})
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/fixture-replay" {
					replays.Add(1)
					_, _ = io.WriteString(w, `{"success":true}`)
					return
				}
				switch r.URL.Query().Get("method") {
				case "logout":
					logouts.Add(1)
					base.ServeHTTP(w, r)
					return
				case "import":
					imports.Add(1)
				default:
					base.ServeHTTP(w, r)
					return
				}
				if r.Method != http.MethodPost || r.URL.Query().Get("_sid") != "SID1" ||
					r.URL.Query().Get("SynoToken") != "TOK1" || r.Header.Get("X-SYNO-TOKEN") != "TOK1" {
					t.Error("import did not preserve established session")
				}
				if err := r.ParseMultipartForm(1 << 20); err != nil {
					t.Error("import multipart not received")
					return
				}
				defer r.MultipartForm.RemoveAll()
				leaf, chain := certpush.SplitLeaf(cert.FullChain())
				for field, want := range map[string][]byte{"key": cert.KeyPEM, "cert": leaf, "inter_cert": chain} {
					f, _, err := r.FormFile(field)
					if err != nil {
						t.Error("missing multipart field")
						continue
					}
					got, readErr := io.ReadAll(f)
					f.Close()
					if readErr != nil || !slices.Equal(got, want) {
						t.Error("wrong multipart field")
					}
				}
				switch tc.action {
				case "drop":
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("fixture could not close connection")
						return
					}
					conn.Close()
					return
				case "truncate":
					w.Header().Set("Content-Length", fmt.Sprint(len(tc.body)+1))
				case "oversize":
					_, _ = io.WriteString(w, tc.body)
					_, _ = io.WriteString(w, strings.Repeat(" ", 8<<20))
					return
				case "redirect":
					w.Header().Set("Location", "/fixture-replay?session=SID1")
				case "redirect other":
					w.Header().Set("Location", other.URL+"/fixture-replay?session=SID1")
				case "cancel":
					select {
					case <-started:
						t.Error("unexpected second import")
						return
					default:
						close(started)
					}
					<-r.Context().Done()
					return
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()

			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal("fixture client could not be created")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- d.Install(ctx, cert) }()
			if tc.action == "cancel" {
				select {
				case <-started:
					cancel()
				case <-done:
					t.Fatal("Install finished before import")
				case <-time.After(3 * time.Second):
					t.Fatal("import did not start")
				}
			}
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Install did not return")
			}
			wantErr := tc.unknown || tc.want != ""
			if (err != nil) != wantErr || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Error("incorrect import outcome")
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Error("safe cause was lost")
			}
			if tc.status >= 300 || (tc.status != 0 && tc.status < 200) {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
					t.Error("HTTP status was not preserved without raw body")
				}
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Error("definite failure diagnostic changed")
			}
			if tc.unknown && (err == nil || !strings.Contains(err.Error(), "did not confirm")) {
				t.Error("unconfirmed diagnostic missing")
			}
			checkImportPrivate(t, err)
			if imports.Load() != 1 || replays.Load() != 0 || logouts.Load() != 1 {
				t.Error("import replayed or session not released exactly once")
			}
		})
	}
}

// Deliberately walk the exposed error tree as well as its top-level text:
// import results must retain classification, not the session-bearing URL
// or an arbitrary transport/body error containing device text.
func checkImportPrivate(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range []string{err.Error(), devmsg.Safe(err)} {
		for _, secret := range []string{"SID1", "TOK1", "fixture-private-reply", "BEGIN PRIVATE KEY", "/webapi/entry.cgi", "/fixture-replay"} {
			if strings.Contains(s, secret) {
				t.Fatal("import error exposes response or request material")
			}
		}
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		checkImportPrivate(t, e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, c := range e.Unwrap() {
			checkImportPrivate(t, c)
		}
	}
}

type fixturePrivateTimeout struct{}

func (fixturePrivateTimeout) Error() string   { return "fixture-private-reply SID1 TOK1" }
func (fixturePrivateTimeout) Timeout() bool   { return true }
func (fixturePrivateTimeout) Temporary() bool { return true }

func TestImportPreservesSafeNestedTransportMarkers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		want    error
		timeout bool
	}{
		{"cancel", context.Canceled, context.Canceled, false},
		{"deadline", context.DeadlineExceeded, context.DeadlineExceeded, true},
		{"drop", io.ErrUnexpectedEOF, io.ErrUnexpectedEOF, false},
		{"timeout", fixturePrivateTimeout{}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(&fakeDSM{})
			defer srv.Close()
			client := *srv.Client()
			tr := client.Transport
			client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Query().Get("method") == "import" {
					if r.Body != nil {
						r.Body.Close()
					}
					if tc.want == nil {
						return nil, tc.err
					}
					return nil, fmt.Errorf("fixture-private-reply SID1 TOK1: %w", tc.err)
				}
				return tr.RoundTrip(r)
			})
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: &client})
			if err != nil {
				t.Fatal("fixture could not be configured")
			}
			err = d.Install(t.Context(), testCert())
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Error("known transport marker and uncertain import outcome lost")
			}
			var ne net.Error
			if (errors.As(err, &ne) && ne.Timeout()) != tc.timeout {
				t.Error("timeout classification changed")
			}
			checkImportPrivate(t, err)
		})
	}
}

func TestCanceledBeforeImportDoesNotSend(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls []string
	reply := func(body string) *http.Response {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			r.Body.Close()
		}
		method := r.URL.Query().Get("method")
		if method == "" {
			method = "login"
		}
		calls = append(calls, method)
		switch method {
		case "login":
			return reply(`{"success":true,"data":{"sid":"SID1","synotoken":"TOK1"}}`), nil
		case "list":
			cancel()
			return reply(`{"success":true,"data":{"certificates":[]}}`), nil
		case "logout":
			return reply(`{"success":true}`), nil
		default:
			t.Error("canceled operation attempted import")
			return nil, context.Canceled
		}
	})}
	d, err := New(Config{BaseURL: "https://nas.example.test", HTTPClient: client})
	if err != nil {
		t.Fatal("fixture could not be configured")
	}
	err = d.Install(ctx, testCert())
	if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Error("pre-dispatch cancellation must stay definite")
	}
	if !slices.Equal(calls, []string{"login", "list", "logout"}) {
		t.Error("unexpected request sequence")
	}
}

// A transport may deliver a complete buffered response after the caller's
// context has expired. Such an ambiguous reply remains unknown, but the
// caller's cancellation classification must survive alongside other causes.
func TestImportBufferedReplyAfterCallerStops(t *testing.T) {
	const privateReply = "fixture-private-reply SID1 TOK1"
	for _, tc := range []struct {
		name, body            string
		status                int
		transportErr, bodyErr error
		unknown               bool
		want                  string
	}{
		{name: "gateway", status: 502, body: privateReply, unknown: true, want: "HTTP 502"},
		{name: "informational", status: 101, unknown: true, want: "HTTP 101"},
		{name: "malformed", body: privateReply, unknown: true, want: "unexpected answer"},
		{name: "missing success", body: `{"data":{}}`, unknown: true, want: "unexpected answer"},
		{name: "duplicate success", body: `{"success":false,"success":true}`, unknown: true, want: "unexpected answer"},
		{name: "oversize", body: strings.Repeat(" ", (8<<20)+1), unknown: true, want: "response exceeded size limit"},
		{name: "transport", transportErr: fmt.Errorf("%s: %w", privateReply, io.EOF), unknown: true, want: devmsg.Safe(io.EOF)},
		{name: "body read", bodyErr: fmt.Errorf("%s: %w", privateReply, io.ErrUnexpectedEOF), unknown: true, want: "unreadable response"},
		{name: "confirmed", body: `{"success":true}`},
		{name: "DSM refusal", body: `{"success":false,"error":{"code":105}}`, want: "DSM error code 105"},
		{name: "HTTP refusal", status: 403, body: privateReply, want: "HTTP 403"},
		{name: "redirect", status: 307, want: "HTTP 307"},
	} {
		for _, deadline := range []bool{false, true} {
			name := tc.name + "/canceled"
			if deadline {
				name = tc.name + "/deadline"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var ctx context.Context
					var cancel context.CancelFunc
					marker := error(context.Canceled)
					if deadline {
						ctx, cancel = context.WithTimeout(t.Context(), time.Second)
						marker = context.DeadlineExceeded
					} else {
						ctx, cancel = context.WithCancel(t.Context())
					}
					defer cancel()
					var calls []string
					reply := func(status int, body string) *http.Response {
						return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
					}
					client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						if r.Body != nil {
							r.Body.Close()
						}
						method := r.URL.Query().Get("method")
						if method == "" {
							method = "login"
						}
						calls = append(calls, method)
						switch method {
						case "login":
							return reply(200, `{"success":true,"data":{"sid":"SID1","synotoken":"TOK1"}}`), nil
						case "list":
							return reply(200, `{"success":true,"data":{"certificates":[]}}`), nil
						case "logout":
							if r.Context().Err() != nil {
								t.Error("cleanup inherited caller cancellation")
							}
							return reply(200, `{"success":true}`), nil
						case "import":
							if ctx.Err() != nil {
								t.Fatal("caller stopped before dispatch")
							}
							if deadline {
								<-ctx.Done()
							} else {
								cancel()
							}
							if tc.transportErr != nil {
								return nil, tc.transportErr
							}
							status := tc.status
							if status == 0 {
								status = 200
							}
							resp := reply(status, tc.body)
							if tc.bodyErr != nil {
								resp.Body = fixtureImportBodyError{tc.bodyErr}
							}
							if status == 307 {
								resp.Header = http.Header{"Location": {"/fixture-replay"}}
							}
							return resp, nil
						default:
							t.Fatal("unexpected fixture request")
							return nil, errors.New("unexpected fixture request")
						}
					})}
					d, err := New(Config{BaseURL: "https://nas.example.test", HTTPClient: client})
					if err != nil {
						t.Fatal("fixture could not be configured")
					}
					err = d.Install(ctx, testCert())
					if errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, marker) != tc.unknown {
						t.Error("caller marker or uncertain outcome classification changed")
					}
					if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
						t.Error("existing diagnostic changed")
					}
					if tc.transportErr != nil && !errors.Is(err, io.EOF) {
						t.Error("safe transport cause lost")
					}
					if tc.bodyErr != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Error("safe body cause lost")
					}
					if tc.status != 0 {
						var status *httpx.StatusError
						if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
							t.Error("HTTP status was not preserved without raw body")
						}
					}
					checkImportPrivate(t, err)
					if !slices.Equal(calls, []string{"login", "list", "import", "logout"}) {
						t.Error("unexpected request sequence")
					}
				})
			})
		}
	}
}

type fixtureImportBodyError struct{ err error }

func (e fixtureImportBodyError) Read([]byte) (int, error) { return 0, e.err }
func (fixtureImportBodyError) Close() error               { return nil }
