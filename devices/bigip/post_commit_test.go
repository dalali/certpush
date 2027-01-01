package bigip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

type partialReplyBody struct{ err error }

func (b partialReplyBody) Read([]byte) (int, error) { return 0, b.err }
func (b partialReplyBody) Close() error             { return nil }

// The fake commits the key/certificate pair before the tested step. A
// later refusal or lost response must not be mistaken for no application;
// otherwise the engine could replay the whole install.
func TestPostCommitOutcome(t *testing.T) {
	const profile = "/mgmt/tm/ltm/profile/client-ssl/~Common~www-clientssl"
	const save = "/mgmt/tm/sys/config"
	const secret = "fixture-private-device-detail"
	for _, step := range []struct{ title, method, path string }{
		{"update profile", http.MethodPatch, profile}, {"save configuration", http.MethodPost, save},
	} {
		for _, tc := range []struct {
			name    string
			status  int
			body    string
			mode    string
			applied bool
			success bool
		}{
			{name: "device refusal", status: 400, body: `{"code":400,"errorStack":[],"message":"fixture-private-device-detail"}`},
			{name: "same origin redirect", status: 307},
			{name: "see other", status: 303},
			{name: "asynchronous", status: 202},
			{name: "explicit error in 200", status: 200, body: `{"code":400,"message":"fixture-private-device-detail"}`},
			{name: "contradictory duplicate code", status: 200, body: `{"code":200,"CODE":400}`},
			{name: "error stack without receipt code", status: 200, body: `{"errorStack":[]}`},
			{name: "pending task", status: 200, body: `{"state":"UPDATING"}`},
			{name: "unknown state", status: 200, body: `{"state":"fixture-unknown"}`},
			{name: "empty state", status: 200, body: `{"state":""}`},
			{name: "malformed state", status: 200, body: `{"state":true}`},
			{name: "null state", status: 200, body: `{"state":null}`},
			{name: "failed task", status: 200, body: `{"state":"FAILED"}`},
			{name: "malformed", status: 200, body: secret},
			{name: "broken JSON", status: 200, body: `{"code":200`},
			{name: "several objects", status: 200, body: `{}{}`},
			{name: "response read interruption", status: 200, mode: "read", applied: true},
			{name: "incomplete framing", status: 200, mode: "short", body: `{}`, applied: true},
			{name: "response lost after apply", mode: "lost", applied: true},
			{name: "caller cancelled after apply", mode: "cancel", applied: true},
			{name: "ordinary acknowledgement", status: 200, body: `{}`, success: true, applied: true},
			{name: "status alone", status: 200, success: true, applied: true},
			{name: "explicit completed state", status: 200, body: `{"state":"COMPLETED"}`, success: true, applied: true},
		} {
			t.Run(step.title+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				f := &fakeBIGIP{failRemove: true}
				srv := fake(t, f)
				attempts, redirected, saves := 0, 0, 0
				client := &http.Client{Transport: workflowTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == "/unexpected" {
						redirected++
						return nil, errors.New(secret)
					}
					if r.Method == http.MethodPost && r.URL.Path == save {
						saves++
					}
					rec := httptest.NewRecorder()
					if r.Method != step.method || r.URL.Path != step.path {
						srv.Config.Handler.ServeHTTP(rec, r)
						resp := rec.Result()
						resp.Request = r
						return resp, nil
					}
					attempts++
					if r.GetBody != nil {
						t.Error("mutating request is replayable")
					}
					if tc.applied {
						srv.Config.Handler.ServeHTTP(rec, r)
					}
					switch tc.mode {
					case "lost":
						return nil, fmt.Errorf("%s: %w", secret, io.ErrUnexpectedEOF)
					case "cancel":
						cancel()
						return nil, fmt.Errorf("%s: %w", secret, ctx.Err())
					}
					res := &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body)), ContentLength: int64(len(tc.body)), Request: r}
					res.Header.Set("Location", srv.URL+"/unexpected")
					if tc.mode == "read" {
						res.Body = partialReplyBody{fmt.Errorf("%s: %w", secret, io.ErrUnexpectedEOF)}
					}
					if tc.mode == "short" {
						res.ContentLength++
					}
					return res, nil
				})}
				d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Save: true, HTTPClient: client})
				if err != nil {
					t.Fatal(err)
				}
				leaf, key := testcert.SelfSigned("fixture.example.test")
				err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
				if tc.success {
					if err != nil || !f.saved || f.profile == nil || d.Note() == "" {
						t.Fatalf("success not confirmed: %v", err)
					}
				} else {
					if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), step.title) ||
						!strings.Contains(err.Error(), "objects are in place") || strings.Count(err.Error(), downloads) != 2 || d.Note() != "" {
						t.Fatalf("wrong partial outcome: %v", err)
					}
					if tc.status != 0 {
						var status *httpx.StatusError
						if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
							t.Fatalf("wrong safe status: %v", err)
						}
					}
					if tc.mode == "cancel" && !errors.Is(err, context.Canceled) {
						t.Error("caller cancellation lost")
					}
					if (tc.mode == "lost" || tc.mode == "read") && !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Error("read cause lost")
					}
					var inspect func(error)
					inspect = func(e error) {
						if e == nil {
							return
						}
						if strings.Contains(e.Error(), secret) || strings.Contains(devmsg.Safe(e), secret) {
							t.Fatal("raw error escaped")
						}
						switch u := e.(type) {
						case interface{ Unwrap() []error }:
							for _, child := range u.Unwrap() {
								inspect(child)
							}
						case interface{ Unwrap() error }:
							inspect(u.Unwrap())
						}
					}
					inspect(err)
				}
				wantSaves := 1
				if step.path == profile && !tc.success {
					wantSaves = 0
				}
				if attempts != 1 || redirected != 0 || saves != wantSaves || f.validations != 1 ||
					f.objects["ssl-key/certpush.key"] == "" || f.objects["ssl-cert/certpush.crt"] == "" ||
					countPostCommitRemovals(f.events) != 2 {
					t.Errorf("attempts=%d redirects=%d saves=%d commits=%d", attempts, redirected, saves, f.validations)
				}
			})
		}
	}
}

func TestPostCommitProfileReadFailureStopsSave(t *testing.T) {
	const profile = "/mgmt/tm/ltm/profile/client-ssl/~Common~www-clientssl"
	for _, tc := range []struct {
		name, body string
		redirect   bool
	}{
		{name: "redirect", redirect: true},
		{name: "duplicate key", body: `{"certKeyChain":[{"key":"/Common/first.key","key":"/Common/second.key","cert":"/Common/first.crt"}]}`},
		{name: "case-conflicting cert", body: `{"certKeyChain":[{"key":"/Common/first.key","cert":"/Common/first.crt","CERT":"/Common/second.crt"}]}`},
		{name: "nested duplicate", body: `{"certKeyChain":[{"key":"/Common/first.key","setting":{"name":"first","Name":"second"}}]}`},
		{name: "missing chain", body: `{}`},
		{name: "null entry", body: `{"certKeyChain":[null]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeBIGIP{}
			srv := fake(t, f)
			reads, patches, saves, redirects := 0, 0, 0, 0
			client := &http.Client{Transport: workflowTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/unexpected" {
					redirects++
					return nil, io.EOF
				}
				rec := httptest.NewRecorder()
				switch {
				case r.Method == http.MethodGet && r.URL.Path == profile:
					reads++
					if reads == 2 {
						if tc.redirect {
							rec.Header().Set("Location", srv.URL+"/unexpected")
							rec.WriteHeader(307)
						} else {
							_, _ = io.WriteString(rec, tc.body)
						}
						break
					}
					fallthrough
				default:
					if r.Method == http.MethodPatch && r.URL.Path == profile {
						patches++
					}
					if r.URL.Path == "/mgmt/tm/sys/config" {
						saves++
					}
					srv.Config.Handler.ServeHTTP(rec, r)
				}
				resp := rec.Result()
				resp.Request = r
				return resp, nil
			})}
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Save: true, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("fixture.example.test")
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || reads != 2 || patches != 0 || saves != 0 || redirects != 0 || f.validations != 1 {
				t.Fatalf("err=%v reads=%d patches=%d saves=%d redirects=%d commits=%d", err, reads, patches, saves, redirects, f.validations)
			}
		})
	}
}

type cancelOnMarshal struct{ cancel context.CancelFunc }

func (b cancelOnMarshal) MarshalJSON() ([]byte, error) {
	b.cancel()
	return []byte(`{}`), nil
}

func TestPostCommitCancellationImmediatelyBeforeDispatch(t *testing.T) {
	for _, method := range []string{http.MethodPatch, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "admin", Password: "pw", HTTPClient: &http.Client{Transport: workflowTransport(func(*http.Request) (*http.Response, error) {
				calls++
				return nil, io.EOF
			})}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.postCommitWrite(ctx, method, "/fixture", cancelOnMarshal{cancel: cancel})
			if !errors.Is(err, context.Canceled) || calls != 0 {
				t.Fatalf("err=%v transport calls=%d", err, calls)
			}
		})
	}
}

func countPostCommitRemovals(events []string) int {
	n := 0
	for _, event := range events {
		if event == "rm" {
			n++
		}
	}
	return n
}
