package jetkvm

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

type installTransport func(*http.Request) (*http.Response, error)

func (f installTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type interruptedInstallBody struct{}

func (interruptedInstallBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (interruptedInstallBody) Close() error             { return nil }

// Public Install with an in-process synthetic transport gives a deterministic
// dispatch boundary, including when a complete buffered reply arrives after
// cancellation. No live service or recorded device response is used.
func TestInstallTLSStateOutcomes(t *testing.T) {
	cert := bundle(t)
	for _, tc := range []struct {
		name, kind, body          string
		status                    int
		unknown, success, refused bool
		marker                    error
	}{
		{name: "null result", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":null}`, success: true},
		{name: "empty result object", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":{}}`, success: true},
		{name: "false result no schema", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":false}`, success: true},
		{name: "explicit refusal", status: 200, body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"private fixture"}}`, refused: true},
		{name: "HTTP refusal", status: 403},
		{name: "redirect 303", status: 303, unknown: true},
		{name: "redirect 307", status: 307, unknown: true},
		{name: "timeout 408", status: 408, unknown: true},
		{name: "500", status: 500, unknown: true},
		{name: "502", status: 502, unknown: true},
		{name: "202", status: 202, unknown: true},
		{name: "204", status: 204, unknown: true},
		{name: "opaque transport", kind: "drop", unknown: true},
		{name: "truncated", kind: "truncate", status: 200, unknown: true},
		{name: "oversized", kind: "oversized", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":null}`, unknown: true},
		{name: "empty response", status: 200, unknown: true},
		{name: "malformed", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":`, unknown: true},
		{name: "invalid UTF-8", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":"` + string([]byte{0xff}) + `"}`, unknown: true},
		{name: "wrong ID", status: 200, body: `{"jsonrpc":"2.0","id":2,"result":null}`, unknown: true},
		{name: "wrong version", status: 200, body: `{"jsonrpc":"1.0","id":1,"result":null}`, unknown: true},
		{name: "missing result", status: 200, body: `{"jsonrpc":"2.0","id":1}`, unknown: true},
		{name: "conflicting result error", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":-32603,"message":"private fixture"}}`, unknown: true},
		{name: "null error with result", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":null,"error":null}`, unknown: true},
		{name: "duplicate result", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":null,"result":{}}`, unknown: true},
		{name: "duplicate Unicode result alias", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":null,"reſult":{}}`, unknown: true},
		{name: "duplicate RPC ID", status: 200, body: `{"jsonrpc":"2.0","id":2,"id":1,"result":null}`, unknown: true},
		{name: "error without code", status: 200, body: `{"jsonrpc":"2.0","id":1,"error":{"message":"private fixture"}}`, unknown: true},
		{name: "error without message", status: 200, body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603}}`, unknown: true},
		{name: "error null code", status: 200, body: `{"jsonrpc":"2.0","id":1,"error":{"code":null,"message":"private fixture"}}`, unknown: true},
		{name: "error null message", status: 200, body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":null}}`, unknown: true},
		{name: "duplicate error code", status: 200, body: `{"jsonrpc":"2.0","id":1,"error":{"code":3,"code":-32603,"message":"private fixture"}}`, unknown: true},
		{name: "Unicode error message alias", status: 200, body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"a","meſsage":"private fixture"}}`, unknown: true},
		{name: "pre-cancel", kind: "before", marker: context.Canceled},
		{name: "pre-deadline", kind: "before", marker: context.DeadlineExceeded},
		{name: "post-cancel", kind: "stop", unknown: true, marker: context.Canceled},
		{name: "post-deadline", kind: "stop", unknown: true, marker: context.DeadlineExceeded},
		{name: "buffered result canceled", kind: "buffered", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":null}`, success: true, marker: context.Canceled},
		{name: "buffered result deadline", kind: "buffered", status: 200, body: `{"jsonrpc":"2.0","id":1,"result":null}`, success: true, marker: context.DeadlineExceeded},
		{name: "buffered refusal canceled", kind: "buffered", status: 200, body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"private fixture"}}`, refused: true, marker: context.Canceled},
		{name: "buffered refusal deadline", kind: "buffered", status: 200, body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"private fixture"}}`, refused: true, marker: context.DeadlineExceeded},
		{name: "buffered unknown canceled", kind: "buffered", status: 200, body: `{}`, unknown: true, marker: context.Canceled},
		{name: "buffered unknown deadline", kind: "buffered", status: 200, body: `{}`, unknown: true, marker: context.DeadlineExceeded},
		{name: "explicit TLS trust", kind: "trust"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
				d, err := New(Config{BaseURL: "https://127.0.0.1", AdminToken: token})
				if err != nil {
					t.Fatal(err)
				}
				calls := 0
				d.client.Transport = installTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.Body != nil {
						defer r.Body.Close()
					}
					var in rpcRequest
					want := customCert{ChainPEM: string(cert.FullChain()), KeyPEM: string(cert.KeyPEM), Kind: "custom"}
					if r.Method != "POST" || r.URL.Path != "/api/rpc" || r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&in) != nil ||
						in.JSONRPC != "2.0" || in.ID != 1 || in.Method != "setTLSState" || len(in.Params) != 1 || in.Params["state"] != want {
						t.Error("unexpected authenticated request")
					}
					if r.GetBody != nil {
						t.Error("write body could be replayed")
					}
					if tc.kind == "drop" {
						return nil, errors.New("private fixture " + token)
					}
					if tc.kind == "trust" {
						return nil, &tls.CertificateVerificationError{Err: errors.New("private fixture " + token)}
					}
					if tc.kind == "stop" {
						stop()
						return nil, fmt.Errorf("private fixture: %w", ctx.Err())
					}
					if tc.kind == "buffered" {
						stop()
					}
					body := tc.body
					if tc.kind == "oversized" {
						body += strings.Repeat(" ", (64<<10)+1)
					}
					resp := &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
					resp.Header.Set("Location", "/private-fixture")
					if tc.kind == "truncate" {
						resp.Body = interruptedInstallBody{}
					}
					return resp, nil
				})
				if tc.kind == "before" {
					stop()
				}
				err = d.Install(ctx, cert)
				var refusal interface{ DeviceRefused() }
				if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.As(err, &refusal) != tc.refused {
					t.Errorf("incorrect disposition: success=%t unknown=%t refusal=%t", err == nil, errors.Is(err, certpush.ErrOutcomeUnknown), errors.As(err, &refusal))
				}
				if tc.marker != nil && errors.Is(err, tc.marker) != (tc.unknown || tc.kind == "before") {
					t.Error("incorrect context marker")
				}
				if err != nil && (strings.Contains(err.Error(), "private fixture") || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "/private-fixture")) {
					t.Error("private reply or URL leaked")
				}
				if tc.status != 0 && tc.status != 200 {
					var status *httpx.StatusError
					if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
						t.Error("safe status lost")
					}
				}
				if tc.kind == "trust" {
					var trust *tls.CertificateVerificationError
					if !errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0 {
						t.Error("trust classification lost")
					}
				}
				want := 1
				if tc.kind == "before" {
					want = 0
				}
				if calls != want {
					t.Errorf("unexpected dispatch count %d", calls)
				}
			})
		})
	}
}
