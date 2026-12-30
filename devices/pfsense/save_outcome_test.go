package pfsense

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

// Synthetic faults around the same certificate-list, save and GUI requests
// described in the public API docs (https://pfrest.org/api-docs/). Only
// independently authored responses are used; no device output.
func TestSaveOutcome(t *testing.T) {
	const list = "GET /api/v2/system/certificates"
	const bind = "PATCH /api/v2/system/webgui/settings"
	const hidden = "fixture-private-marker"
	const ack = `{"code":200,"data":{"id":1,"refid":"fixture-ref","descr":"certpush"}}`
	for _, method := range []string{http.MethodPost, http.MethodPatch} {
		for _, webGUI := range []bool{true, false} {
			scope := method + "/upload-only"
			if webGUI {
				scope = method + "/with-GUI"
			}
			for _, tc := range []struct {
				name, body, action string
				status             int
				unknown            bool
			}{
				{name: "valid", body: ack},
				{name: "valid minimal data", body: `{"data":{"refid":"fixture-ref"}}`},
				{name: "valid case-folded fields", body: `{"DATA":{"REFID":"fixture-ref"},"Code":200}`},
				{name: "valid unrelated duplicate fields", body: `{"extra":1,"extra":2,"data":{"refid":"fixture-ref","note":1,"note":2,"other":{"refid":"fixture-other","refid":"fixture-other"}}}`},
				{name: "duplicate data", body: `{"data":{"refid":"fixture-other"},"data":{"refid":"fixture-ref"}}`, unknown: true},
				{name: "duplicate data null", body: `{"data":{"refid":"fixture-ref"},"data":null}`, unknown: true},
				{name: "duplicate case-folded data", body: `{"data":{"refid":"fixture-other"},"DATA":{"refid":"fixture-ref"}}`, unknown: true},
				{name: "duplicate refid", body: `{"data":{"refid":"fixture-other","refid":"fixture-ref"}}`, unknown: true},
				{name: "duplicate refid null", body: `{"data":{"refid":"fixture-ref","refid":null}}`, unknown: true},
				{name: "duplicate case-folded refid", body: `{"data":{"refid":"fixture-other","REFID":"fixture-ref"}}`, unknown: true},
				{name: "duplicate escaped refid", body: `{"data":{"refid":"fixture-other","ref\u0069d":"fixture-ref"}}`, unknown: true},
				{name: "duplicate envelope code", body: `{"code":400,"CODE":200,"data":{"refid":"fixture-ref"}}`, unknown: true},
				{name: "contradictory envelope refusal", body: `{"code":403,"data":{"refid":"fixture-ref"}}`, unknown: true},
				{name: "contradictory envelope server error", body: `{"code":503,"data":{"refid":"fixture-ref"}}`, unknown: true},
				{name: "malformed envelope code", body: `{"code":"fixture-private-marker","data":{"refid":"fixture-ref"}}`, unknown: true},
				{name: "null envelope code", body: `{"code":null,"data":{"refid":"fixture-ref"}}`, unknown: true},
				{name: "empty", unknown: true},
				{name: "null", body: "null", unknown: true},
				{name: "missing data", body: `{"code":200}`, unknown: true},
				{name: "missing reference", body: `{"data":{"descr":"certpush"}}`, unknown: true},
				{name: "wrong data shape", body: `{"data":[]}`, unknown: true},
				{name: "wrong reference type", body: `{"data":{"refid":["` + hidden + `"]}}`, unknown: true},
				{name: "invalid JSON", body: hidden, unknown: true},
				{name: "trailing JSON", body: ack + hidden, unknown: true},
				{name: "oversize with valid prefix", body: ack + strings.Repeat(" ", 8<<20), unknown: true},
				{name: "truncated HTTP body", action: "truncated", body: ack, unknown: true},
				{name: "connection dropped", action: "drop", unknown: true},
				{name: "server error", status: 500, body: hidden, unknown: true},
				{name: "gateway error", status: 502, body: hidden, unknown: true},
				{name: "client refusal", status: 400, body: hidden},
				{name: "forbidden truncated reply", status: 403, action: "truncated", body: hidden},
				{name: "same-host redirect", status: 307, action: "redirect"},
				{name: "same-host permanent redirect", status: 308, action: "redirect"},
				{name: "same-host changed-method redirect", status: 302, action: "redirect"},
				{name: "other-host redirect", status: 307, action: "cross"},
			} {
				t.Run(scope+"/"+tc.name, func(t *testing.T) {
					var mu sync.Mutex
					var calls []string
					other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						t.Error("save redirected to another host")
					}))
					defer other.Close()
					srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						call := r.Method + " " + r.URL.Path
						mu.Lock()
						calls = append(calls, call)
						mu.Unlock()
						switch call {
						case list:
							if method == http.MethodPatch {
								_, _ = io.WriteString(w, `{"data":[{"id":1,"refid":"fixture-ref","descr":"certpush"}]}`)
							} else {
								_, _ = io.WriteString(w, `{"data":[]}`)
							}
						case method + " /api/v2/system/certificate":
							var payload map[string]any
							if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
								t.Error("invalid save payload")
							}
							if payload["prv"] != string(certificate.KeyPEM) || payload["crt"] != string(certificate.FullChain()) || payload["descr"] != "certpush" {
								t.Error("certificate request payload changed")
							}
							if method == http.MethodPatch && payload["id"] != float64(1) {
								t.Error("patch item ID changed")
							}
							if method == http.MethodPost && payload["id"] != nil {
								t.Error("create unexpectedly included ID")
							}
							status := tc.status
							if status == 0 {
								status = 200
							}
							switch tc.action {
							case "drop":
								conn, _, err := w.(http.Hijacker).Hijack()
								if err != nil {
									t.Error("failed to drop fixture connection")
									return
								}
								_ = conn.Close()
								return
							case "truncated":
								w.Header().Set("Content-Length", "1000")
							case "redirect":
								w.Header().Set("Location", "/redirected?marker="+hidden)
							case "cross":
								w.Header().Set("Location", other.URL+"/redirected?marker="+hidden)
							}
							w.WriteHeader(status)
							_, _ = io.WriteString(w, tc.body)
						case bind:
							var payload map[string]string
							if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload["sslcertref"] != "fixture-ref" {
								t.Error("wrong binding payload")
							}
						default:
							t.Error("unexpected extra request")
							w.WriteHeader(400)
						}
					}))
					defer srv.Close()
					d, err := New(Config{BaseURL: srv.URL, APIKey: hidden, WebGUI: webGUI, HTTPClient: srv.Client()})
					if err != nil {
						t.Fatal(err)
					}
					err = d.Install(t.Context(), certificate)
					success := !tc.unknown && tc.status == 0
					if (err == nil) != success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
						t.Errorf("incorrect save disposition: %v", err)
					}
					if tc.status != 0 {
						var st *httpx.StatusError
						if !errors.As(err, &st) || st.Code != tc.status || st.Body != "" {
							t.Error("missing sanitized HTTP status")
						}
					}
					if err != nil {
						var raw *url.Error
						if strings.Contains(err.Error(), hidden) || errors.As(err, &raw) {
							t.Error("save error exposed raw response or URL")
						}
					}
					want := []string{list, method + " /api/v2/system/certificate"}
					if success && webGUI {
						want = append(want, bind)
					}
					mu.Lock()
					defer mu.Unlock()
					if !slices.Equal(calls, want) {
						t.Errorf("unexpected requests: %v", calls)
					}
				})
			}
		}
	}
}

func TestSavePatchMismatchedReferenceUploadOnly(t *testing.T) {
	for _, bind := range []bool{false, true} {
		srv, calls, _ := fake(t, `,{"id":1,"refid":"fixture-previous","descr":"certpush"}`, false)
		d, err := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: bind, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		err = d.Install(t.Context(), certificate)
		if !errors.Is(err, certpush.ErrOutcomeUnknown) || len(*calls) != 2 {
			t.Fatalf("mismatch not left unconfirmed: %v", err)
		}
	}
}

func TestSaveCancellationBoundary(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPatch} {
		for _, before := range []bool{false, true} {
			t.Run(method+map[bool]string{true: "/before", false: "/after"}[before], func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls []string
				d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: "fixture", WebGUI: true, HTTPClient: &http.Client{Transport: bindingTimeoutTransport(func(r *http.Request) (*http.Response, error) {
					calls = append(calls, r.Method)
					switch r.Method {
					case http.MethodGet:
						body := `{"data":[]}`
						if method == http.MethodPatch {
							body = `{"data":[{"id":1,"refid":"fixture-ref","descr":"certpush"}]}`
						}
						if before {
							cancel()
						}
						return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
					default:
						cancel()
						return nil, fmt.Errorf("fixture-private-marker: %w", ctx.Err())
					}
				})}})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(ctx, certificate)
				if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) == before {
					t.Errorf("incorrect cancellation disposition: %v", err)
				}
				want := []string{http.MethodGet}
				if !before {
					want = append(want, method)
				}
				if !slices.Equal(calls, want) {
					t.Errorf("unexpected requests %v", calls)
				}
			})
		}
	}
}

// Upload-only callers do not need a reference for an existing GUI binding.
// Preserve the existing list behavior, but still require a save reference.
func TestSavePatchUploadOnlyWithoutListedReference(t *testing.T) {
	srv, calls, _ := fake(t, `,{"id":1,"descr":"certpush"}`, false)
	d, err := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: false, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Install(t.Context(), certificate); err != nil || len(*calls) != 2 {
		t.Fatalf("acknowledged upload-only patch failed: %v", err)
	}
}

// A custom RoundTripper can return an already buffered reply as its caller
// cancels. Keep cancellation alongside an uncertain outcome, not instead of
// it; a known successful acknowledgment or definite refusal stays known.
func TestSaveBufferedResponseCancellation(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPatch} {
		for _, tt := range []struct {
			name, body string
			status     int
			unknown    bool
		}{
			{"malformed", "{", 200, true},
			{"missing", `{"data":{}}`, 200, true},
			{"duplicate", `{"data":{"refid":"fixture-ref","refid":null}}`, 200, true},
			{"wrong code", `{"code":403,"data":{"refid":"fixture-ref"}}`, 200, true},
			{"server error", "fixture-private-marker", 503, true},
			{"valid", `{"data":{"refid":"fixture-ref"}}`, 200, false},
			{"refused", "fixture-private-marker", 403, false},
			{"mismatch", `{"data":{"refid":"fixture-other"}}`, 200, method == http.MethodPatch},
		} {
			for _, webGUI := range []bool{false, true} {
				// A known successful certificate save deliberately leaves
				// the later GUI path unchanged; only test upload-only
				// success here, and prove uncertain/refused saves stop
				// before GUI binding even when configured.
				if webGUI && !tt.unknown && tt.status < 300 {
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/gui=%t", method, tt.name, webGUI), func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					var calls []string
					d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: "fixture", WebGUI: webGUI, HTTPClient: &http.Client{Transport: bindingTimeoutTransport(func(r *http.Request) (*http.Response, error) {
						calls = append(calls, r.Method+" "+r.URL.Path)
						if r.Method == http.MethodGet {
							list := `{"data":[]}`
							if method == http.MethodPatch {
								list = `{"data":[{"id":1,"refid":"fixture-ref","descr":"certpush"}]}`
							}
							return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(list))}, nil
						}
						cancel()
						return &http.Response{StatusCode: tt.status, Body: io.NopCloser(strings.NewReader(tt.body))}, nil
					})}})
					if err != nil {
						t.Fatal(err)
					}
					err = d.Install(ctx, certificate)
					if errors.Is(err, certpush.ErrOutcomeUnknown) != tt.unknown || errors.Is(err, context.Canceled) != tt.unknown {
						t.Errorf("wrong buffered-response outcome: %v", err)
					}
					if (err == nil) != (!tt.unknown && tt.status < 300) {
						t.Errorf("wrong success result: %v", err)
					}
					if tt.status >= 300 {
						var status *httpx.StatusError
						if !errors.As(err, &status) || status.Code != tt.status || status.Body != "" {
							t.Error("status cause lost")
						}
					}
					if !slices.Equal(calls, []string{"GET /api/v2/system/certificates", method + " /api/v2/system/certificate"}) {
						t.Errorf("unexpected requests: %v", calls)
					}
					if err != nil && strings.Contains(err.Error(), "fixture-private-marker") {
						t.Error("unsafe error")
					}
				})
			}
		}
	}
}
