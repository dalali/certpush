package kong

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

type mutationTransport func(*http.Request) (*http.Response, error)

func (f mutationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type interruptedMutationBody struct{}

func (interruptedMutationBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (interruptedMutationBody) Close() error             { return nil }

// Synthetic public Install traces cover both Admin certificate writes while
// retaining exact read-by-SNI, ownership, payload and authentication behavior.
func TestInstallCertificateMutationOutcome(t *testing.T) {
	cert := certFor(firstName, secondName)
	cert.ChainPEM = certFor("chain.example.test").CertPEM
	names := []string{firstName, secondName}
	tag := fmt.Sprintf("certpush-%x", sha256.Sum256([]byte(strings.Join(names, "\x00"))))
	for _, update := range []bool{false, true} {
		for _, tc := range []struct {
			name, kind       string
			status           int
			unknown, success bool
			marker           error
		}{
			{name: "normal ack", success: true},
			{name: "empty ack", kind: "empty", success: true},
			{name: "positive exact length", kind: "length exact", success: true},
			{name: "unknown length", kind: "length unknown", success: true},
			{name: "declared length short", kind: "length short", unknown: true},
			{name: "declared length long", kind: "length long", unknown: true},
			{name: "204 with body", status: 204, kind: "nonempty 204", unknown: true},
			{name: "buffered mismatched canceled", kind: "buffered length", unknown: true, marker: context.Canceled},
			{name: "buffered mismatched deadline", kind: "buffered length", unknown: true, marker: context.DeadlineExceeded},
			{name: "204", status: 204, success: update, unknown: !update},
			{name: "other complete success", kind: "other success", unknown: true},
			{name: "accepted", status: 202, unknown: true},
			{name: "redirect 303", status: 303, unknown: true},
			{name: "redirect 307", status: 307, unknown: true},
			{name: "HTTP 400", status: 400},
			{name: "HTTP 403", status: 403},
			{name: "HTTP 409", status: 409},
			{name: "408", status: 408, unknown: true},
			{name: "500", status: 500, unknown: true},
			{name: "502", status: 502, unknown: true},
			{name: "drop", kind: "drop", unknown: true},
			{name: "truncated", kind: "truncate", unknown: true},
			{name: "oversized", kind: "oversized", unknown: true},
			{name: "pre-cancel", kind: "before", marker: context.Canceled},
			{name: "pre-deadline", kind: "before", marker: context.DeadlineExceeded},
			{name: "post-cancel", kind: "stop", unknown: true, marker: context.Canceled},
			{name: "post-deadline", kind: "stop", unknown: true, marker: context.DeadlineExceeded},
			{name: "buffered confirmed canceled", kind: "buffered", success: true, marker: context.Canceled},
			{name: "buffered confirmed deadline", kind: "buffered", success: true, marker: context.DeadlineExceeded},
			{name: "buffered refusal canceled", kind: "buffered", status: 403, marker: context.Canceled},
			{name: "buffered refusal deadline", kind: "buffered", status: 403, marker: context.DeadlineExceeded},
			{name: "buffered unknown canceled", kind: "buffered", status: 502, unknown: true, marker: context.Canceled},
			{name: "buffered unknown deadline", kind: "buffered", status: 502, unknown: true, marker: context.DeadlineExceeded},
			{name: "explicit TLS trust", kind: "trust"},
		} {
			mode, method, path, normal := "create", "POST", "/workspace/certificates", 201
			if update {
				mode, method, path, normal = "update", "PATCH", "/workspace/certificates/"+fixtureID, 200
			}
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					if tc.marker == context.DeadlineExceeded {
						cancel()
						ctx, cancel = context.WithTimeout(t.Context(), time.Second)
					}
					defer cancel()
					stop := func() {
						if tc.marker == context.DeadlineExceeded {
							<-ctx.Done()
						} else {
							cancel()
						}
					}
					var calls []string
					status := tc.status
					if status == 0 {
						status = normal
					}
					if tc.kind == "other success" {
						if update {
							status = 201
						} else {
							status = 200
						}
					}
					client := &http.Client{Transport: mutationTransport(func(r *http.Request) (*http.Response, error) {
						calls = append(calls, r.Method+" "+r.URL.Path)
						if r.Body != nil {
							defer r.Body.Close()
						}
						if r.Header.Get("Kong-Admin-Token") != fixtureToken {
							t.Error("authentication changed")
						}
						reply := func(code int, body string) *http.Response {
							return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
						}
						if r.Method == "GET" {
							if r.URL.Path != "/workspace/certificates/"+firstName && r.URL.Path != "/workspace/certificates/"+secondName {
								t.Error("unexpected lookup")
							}
							if tc.kind == "before" && r.URL.Path == "/workspace/certificates/"+secondName {
								stop()
							}
							if update {
								entity, _ := json.Marshal(certificate{ID: fixtureID, SNIs: names, Tags: []string{tag}})
								return reply(200, string(entity)), nil
							}
							return reply(404, "private fixture"), nil
						}
						if r.Method != method || r.URL.Path != path {
							t.Error("unexpected write")
						}
						var got upload
						if json.NewDecoder(r.Body).Decode(&got) != nil || got.Cert != string(cert.FullChain()) || got.Key != string(cert.KeyPEM) || r.Header.Get("Content-Type") != "application/json" {
							t.Error("write payload changed")
						}
						if update {
							if got.SNIs != nil || got.Tags != nil {
								t.Error("update touched bindings")
							}
						} else if !reflect.DeepEqual(got.SNIs, names) || !reflect.DeepEqual(got.Tags, []string{tag}) {
							t.Error("create binding or ownership changed")
						}
						if r.GetBody != nil {
							t.Error("write body could be replayed")
						}
						if tc.kind == "drop" {
							return nil, fmt.Errorf("private fixture: %w", io.EOF)
						}
						if tc.kind == "trust" {
							return nil, &tls.CertificateVerificationError{Err: errors.New("private fixture")}
						}
						if tc.kind == "stop" {
							stop()
							return nil, fmt.Errorf("private fixture: %w", ctx.Err())
						}
						if strings.HasPrefix(tc.kind, "buffered") {
							stop()
						}
						body := "private fixture " + fixtureToken
						if tc.kind == "empty" || (status == 204 && tc.kind != "nonempty 204") {
							body = ""
						}
						if tc.kind == "oversized" {
							body = strings.Repeat(" ", (8<<20)+1)
						}
						resp := reply(status, body)
						resp.Header.Set("Location", "/private-fixture")
						switch tc.kind {
						case "length exact":
							resp.ContentLength = int64(len(body))
						case "length unknown":
							resp.ContentLength = -1
						case "length short":
							resp.ContentLength = int64(len(body) - 1)
						case "length long", "buffered length":
							resp.ContentLength = int64(len(body) + 1)
						}
						if tc.kind == "truncate" {
							resp.Body = interruptedMutationBody{}
						}
						return resp, nil
					})}
					d, err := New(Config{BaseURL: "https://fixture.example.test/workspace", VerifyAddr: "gateway.example.test:443", AdminToken: fixtureToken, HTTPClient: client})
					if err != nil {
						t.Fatal(err)
					}
					err = d.Install(ctx, cert)
					if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
						t.Errorf("incorrect disposition: success=%t unknown=%t", err == nil, errors.Is(err, certpush.ErrOutcomeUnknown))
					}
					if tc.marker != nil && errors.Is(err, tc.marker) != (tc.unknown || tc.kind == "before") {
						t.Error("incorrect context marker")
					}
					if err != nil && (strings.Contains(err.Error(), "private fixture") || strings.Contains(err.Error(), fixtureToken) || strings.Contains(err.Error(), "/private-fixture")) {
						t.Error("private reply or target leaked")
					}
					if err != nil && tc.unknown && !strings.Contains(devmsg.Safe(err), "not confirmed") {
						t.Error("lost safe unknown diagnostic")
					}
					if err != nil && tc.kind != "drop" && tc.kind != "trust" && tc.kind != "stop" && tc.kind != "before" {
						var hs *httpx.StatusError
						if !errors.As(err, &hs) || hs.Code != status || hs.Body != "" {
							t.Error("safe status lost")
						}
					}
					if tc.kind == "trust" {
						var trust *tls.CertificateVerificationError
						if !errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0 {
							t.Error("trust classification lost")
						}
					}
					want := []string{"GET /workspace/certificates/" + firstName, "GET /workspace/certificates/" + secondName}
					if tc.kind != "before" {
						want = append(want, method+" "+path)
					}
					if !reflect.DeepEqual(calls, want) {
						t.Errorf("unexpected trace: %v", calls)
					}
				})
			})
		}
	}
}
