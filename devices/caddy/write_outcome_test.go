package caddy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

type outcomeBody struct {
	io.Reader
	closed bool
	reads  int
}

func (b *outcomeBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *outcomeBody) Close() error               { b.closed = true; return nil }

// Conditional Admin API mutation is an individual transaction; a stale
// If-Match is explicitly refused. These are synthetic HTTP receipts.
// https://caddyserver.com/docs/api#concurrent-config-changes
func TestCaddyWriteOutcome(t *testing.T) {
	const origin = "https://admin.example.test"
	const detail = "synthetic-private-response"
	cert := bundle()
	entry := pemEntry{Certificate: string(cert.FullChain()), Key: string(cert.KeyPEM), Tags: []string{fakeTag}}
	for _, route := range []struct {
		name, config, method, path string
		payload                    any
	}{
		{"create TLS app", `null`, http.MethodPut, tlsPath, map[string]any{"certificates": map[string]any{"load_pem": []pemEntry{entry}}}},
		{"append PEM", `{"certificates":{"load_pem":[]}}`, http.MethodPost, pemPath, entry},
		{"replace PEM", `{"certificates":{"load_pem":[{"tags":["foreign"],"certificate":"unrelated"},{"tags":["certpush-site","selector"],"certificate":"old","key":"old","other":true}]}}`, http.MethodPatch, pemPath + "/1", map[string]any{"tags": []string{fakeTag, "selector"}, "certificate": entry.Certificate, "key": entry.Key, "other": true}},
	} {
		t.Run(route.name, func(t *testing.T) {
			expected, err := json.Marshal(route.payload)
			if err != nil {
				t.Fatal(err)
			}
			var want any
			if json.Unmarshal(expected, &want) != nil {
				t.Fatal("invalid expected payload")
			}
			for _, tc := range []struct {
				name, fault                          string
				status                               int
				unknown, canceled, deadline, success bool
			}{
				{name: "complete success", status: 200, success: true},
				{name: "empty success", status: 200, fault: "empty", success: true},
				{name: "buffered success canceled", status: 200, fault: "cancel", success: true},
				{name: "stale config", status: 412},
				{name: "buffered stale config canceled", status: 412, fault: "cancel"},
				{name: "config refusal", status: 400},
				{name: "auth refusal", status: 401},
				{name: "permission refusal", status: 403},
				{name: "scoped conflict", status: 409},
				{name: "unexpected created", status: 201, unknown: true},
				{name: "async accepted", status: 202, unknown: true},
				{name: "unexpected empty", status: 204, unknown: true},
				{name: "see other", status: 303, unknown: true},
				{name: "temporary redirect", status: 307, unknown: true},
				{name: "request timeout", status: 408, unknown: true},
				{name: "server error", status: 500, unknown: true},
				{name: "gateway error", status: 503, unknown: true},
				{name: "buffered ambiguous cancellation", status: 503, fault: "cancel", unknown: true, canceled: true},
				{name: "interrupted transport", fault: "transport", unknown: true},
				{name: "transport deadline", fault: "timeout", unknown: true, deadline: true},
				{name: "transport cancellation", fault: "cancel transport", unknown: true, canceled: true},
				{name: "pre-dispatch canceled", fault: "pre-cancel", canceled: true},
				{name: "trust failure", fault: "trust"},
				{name: "direct hostname failure", fault: "hostname"},
				{name: "truncated success", status: 200, fault: "truncated", unknown: true},
				{name: "declared length mismatch", status: 200, fault: "short", unknown: true},
				{name: "oversize success", status: 200, fault: "oversize", unknown: true},
				{name: "size limit accepted", status: 200, fault: "limit", success: true},
				{name: "buffered oversize cancellation", status: 200, fault: "cancel oversize", unknown: true, canceled: true},
				{name: "body canceled", status: 200, fault: "cancel body", unknown: true, canceled: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					var trace []string
					var responseBody *outcomeBody
					redirects := 0
					client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { redirects++; return nil }}
					client.Transport = adminFixtureTransport(func(r *http.Request) (*http.Response, error) {
						trace = append(trace, r.Method+" "+r.URL.Path)
						if r.Method == http.MethodGet {
							if len(trace) != 1 || r.URL.String() != origin+tlsPath || r.Header.Get("If-Match") != "" || r.Header.Get("Accept") != "application/json" {
								t.Fatal("unexpected admin read")
							}
							if tc.fault == "pre-cancel" {
								cancel()
							}
							return &http.Response{StatusCode: 200, Header: http.Header{"Etag": {firstETag}}, Body: io.NopCloser(strings.NewReader(route.config))}, nil
						}
						if len(trace) != 2 || r.URL.String() != origin+route.path || r.Method != route.method || r.Header.Get("If-Match") != firstETag || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
							t.Fatal("unexpected guarded config mutation")
						}
						if r.GetBody != nil {
							t.Error("mutation body can be replayed")
						}
						var got any
						if json.NewDecoder(r.Body).Decode(&got) != nil || !reflect.DeepEqual(got, want) {
							t.Fatal("guarded config payload changed")
						}
						_ = r.Body.Close()
						switch tc.fault {
						case "transport":
							return nil, fmt.Errorf("%s: %w", detail, io.ErrUnexpectedEOF)
						case "timeout":
							return nil, fmt.Errorf("%s: %w", detail, context.DeadlineExceeded)
						case "cancel transport":
							cancel()
							return nil, fmt.Errorf("%s: %w", detail, context.Canceled)
						case "trust":
							return nil, &tls.CertificateVerificationError{Err: errors.New(detail), UnverifiedCertificates: []*x509.Certificate{{DNSNames: []string{detail}}}}
						case "hostname":
							return nil, &x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{detail}}, Host: detail}
						}
						if strings.HasPrefix(tc.fault, "cancel") {
							cancel()
						}
						b := detail + string(cert.KeyPEM)
						if tc.fault == "empty" || tc.status == 204 {
							b = ""
						}
						var reader io.Reader = strings.NewReader(b)
						length := int64(len(b))
						switch tc.fault {
						case "truncated":
							reader = io.MultiReader(reader, iotest.ErrReader(fmt.Errorf("%s: %w", detail, io.ErrUnexpectedEOF)))
						case "short":
							length++
						case "oversize", "cancel oversize":
							reader = strings.NewReader(strings.Repeat("x", (8<<20)+1))
							length = -1
						case "limit":
							reader = strings.NewReader(strings.Repeat("x", 8<<20))
							length = 8 << 20
						case "cancel body":
							reader = iotest.ErrReader(fmt.Errorf("%s: %w", detail, context.Canceled))
							length = -1
						}
						responseBody = &outcomeBody{Reader: reader}
						res := &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: responseBody, ContentLength: length}
						if tc.status >= 300 && tc.status < 400 {
							res.Header.Set("Location", "https://other.example.test/fixture")
						}
						return res, nil
					})
					d := deviceFor(t, origin, client)
					err = d.Install(ctx, cert)
					if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.Canceled) != tc.canceled || errors.Is(err, context.DeadlineExceeded) != tc.deadline {
						t.Fatalf("unexpected outcome: %v", err)
					}
					wantTrace := []string{http.MethodGet + " " + tlsPath}
					if tc.fault != "pre-cancel" {
						wantTrace = append(wantTrace, route.method+" "+route.path)
					}
					if !reflect.DeepEqual(trace, wantTrace) || redirects != 0 {
						t.Fatal("unexpected replay, redirect or follow-up read")
					}
					if tc.status != 0 && !tc.success {
						var status *httpx.StatusError
						if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
							t.Fatal("missing safe HTTP status")
						}
					}
					if tc.status == 412 && !strings.Contains(err.Error(), "config changed since it was read; run again against the new config") {
						t.Fatal("lost stale-config recovery guidance")
					}
					if responseBody != nil && !responseBody.closed {
						t.Fatal("unclosed response")
					}
					if tc.status != 200 && responseBody != nil && responseBody.reads != 0 {
						t.Fatal("unexpected response body read")
					}
					if tc.fault == "trust" {
						var trust *tls.CertificateVerificationError
						if !errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0 || strings.Contains(trust.Error(), detail) {
							t.Fatal("unsafe trust error")
						}
					}
					if tc.fault == "hostname" {
						var trust x509.HostnameError
						if !errors.As(err, &trust) || strings.Contains(trust.Error(), detail) {
							t.Fatal("unsafe hostname error")
						}
					}
					if (tc.fault == "transport" || tc.fault == "truncated") && !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Fatal("transport interruption cause was lost")
					}
					assertSafeOutcomeTree(t, err, detail, "PRIVATE KEY", origin, firstETag)
					if client.CheckRedirect(nil, nil) != nil || redirects != 1 {
						t.Fatal("caller redirect policy modified")
					}
				})
			}
		})
	}
}

func assertSafeOutcomeTree(t *testing.T, err error, forbidden ...string) {
	t.Helper()
	if err == nil {
		return
	}
	if _, raw := err.(*url.Error); raw {
		t.Fatal("raw URL error escaped")
	}
	for _, text := range forbidden {
		if strings.Contains(err.Error(), text) {
			t.Fatal("config or request detail escaped")
		}
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, cause := range e.Unwrap() {
			assertSafeOutcomeTree(t, cause, forbidden...)
		}
	case interface{ Unwrap() error }:
		assertSafeOutcomeTree(t, e.Unwrap(), forbidden...)
	}
}
