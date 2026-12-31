package ciscoftd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

// Cleanup uses the same bounded context as the incoming confirmation reads.
// A fake transport cancels that context just as the relevant response arrives,
// including when the DELETE may already have been accepted.
func TestCleanupRespectsReadBackBudget(t *testing.T) {
	const (
		objects = "GET /object/internalcertificates"
		pending = "GET /operational/pendingchanges"
		deleteA = "DELETE /object/internalcertificates/a"
		deleteB = "DELETE /object/internalcertificates/b"
		deploy  = "POST /operational/deploy"
		poll    = "GET /operational/deploy/job"
	)
	for _, tc := range []struct {
		name       string
		cancelAt   int
		failDelete bool
		want       []string
	}{
		{"normal", 0, false, []string{objects, pending, deleteA, deleteB, pending, deploy, poll}},
		{"before delete", 2, false, []string{objects, pending}},
		{"accepted delete", 3, false, []string{objects, pending, deleteA}},
		{"failed delete", 3, true, []string{objects, pending, deleteA}},
		{"before deploy", 5, false, []string{objects, pending, deleteA, deleteB, pending}},
		{"during deploy", 6, false, []string{objects, pending, deleteA, deleteB, pending, deploy}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.Context()
			reading, cancel := context.WithTimeout(parent, time.Minute)
			defer cancel()
			deadline, _ := reading.Deadline()
			var calls []string
			a, b := earlier(t, "a"), earlier(t, "b")
			reply := func(status int, body string) *http.Response {
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
			}
			client := &http.Client{Transport: fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				step := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/fdm/latest")
				calls = append(calls, step)
				if r.Header.Get("Authorization") != "Bearer fixture" {
					t.Error("missing fixture session")
				}
				if bound, ok := r.Context().Deadline(); !ok || bound.After(deadline) {
					t.Error("request exceeded read-back deadline")
				}
				if r.Context().Err() != nil {
					if step != poll || tc.name != "during deploy" {
						t.Error("request started after read-back cancellation")
					}
					return nil, r.Context().Err()
				}
				if len(calls) == tc.cancelAt {
					cancel()
				}
				switch step {
				case objects:
					list, err := json.Marshal(items([]any{map[string]any{"id": "current", "name": "certpush-current"}, a, b,
						map[string]any{"id": "ca", "name": "certpush-ca-x"}, map[string]any{"id": "unowned", "name": "unowned"}}))
					if err != nil {
						t.Error(err)
					}
					return reply(200, string(list)), nil
				case pending:
					return reply(200, `{"items":[],"paging":{"count":0,"offset":0}}`), nil
				case deleteA, deleteB:
					if tc.failDelete {
						return reply(422, ""), nil
					}
					return reply(204, ""), nil
				case deploy:
					return reply(200, `{"id":"job"}`), nil
				case poll:
					return reply(200, `{"state":"DEPLOYED","endTime":1}`), nil
				default:
					t.Errorf("unexpected fixture request: %s", step)
					return reply(500, ""), nil
				}
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture", Password: "fixture", HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			var confirmed, reread bool
			d.confirmHTTPS = func(ctx context.Context, _ []byte) error {
				confirmed = true
				if ctx != reading {
					t.Error("HTTPS confirmation used wrong budget")
				}
				return nil
			}
			err = d.cleanup(reading, &session{d: d, token: "fixture"}, "certpush-current", "", nil, func(ctx context.Context) error {
				reread = true
				if !confirmed || ctx != reading {
					t.Error("setting readback used wrong budget or order")
				}
				return nil
			})
			wantIncomplete := tc.name == "accepted delete" || tc.name == "before deploy" || tc.name == "during deploy"
			if errors.Is(err, certpush.ErrInstallCleanupIncomplete) != wantIncomplete || errors.Is(err, certpush.ErrOutcomeUnknown) || (err != nil && !wantIncomplete) {
				t.Fatalf("wrong cleanup disposition: %v", err)
			}
			if !confirmed || !reread || parent.Err() != nil || !slices.Equal(calls, tc.want) {
				t.Fatalf("unexpected cleanup sequence: %v", calls)
			}
		})
	}
}

// The certificate activation is already confirmed when cleanup begins.
// Cancellation during best-effort cleanup must not turn that result into a
// failed installation or cause another mutation.
func TestInstallKeepsConfirmedResultWhenCleanupCanceled(t *testing.T) {
	f := newFDM()
	f.internal["old"] = earlier(t, "old")
	d := dev(t, f, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var confirmed bool
	d.confirmHTTPS = func(context.Context, []byte) error {
		confirmed = true
		cancel()
		return nil
	}
	if err := d.Install(ctx, certificate(t)); err != nil {
		t.Fatal("cleanup cancellation replaced the confirmed installation result")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !confirmed || ctx.Err() == nil || f.internal["old"] == nil || f.deploys != 1 {
		t.Fatal("cleanup cancellation changed objects or deployment count")
	}
}
