package avi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// Exercise the actual public Install and authenticated controller request
// trace. Every attempted PATCH retains its staged SSL object.
func TestInstallPortalPatchOutcome(t *testing.T) {
	const staged = "sslkeyandcertificate-20200000-2000-3000-4000-000000000002"
	const old = "sslkeyandcertificate-10100000-2000-3000-4000-000000000001"
	leaf, key := testcert.SelfSigned("avi.example.test")
	for _, tc := range []struct {
		name, kind                 string
		status                     int
		unknown, success, canceled bool
	}{
		{name: "confirmed", success: true},
		{name: "confirmed legacy 201", status: 201, success: true},
		{name: "refusal", status: 403},
		{name: "redirect", status: 307},
		{name: "request timeout", status: 408, unknown: true},
		{name: "server failure", status: 500, unknown: true},
		{name: "gateway failure", status: 502, unknown: true},
		{name: "no acknowledgement", status: 204, unknown: true},
		{name: "drop", kind: "drop", unknown: true},
		{name: "truncated", kind: "truncate", unknown: true},
		{name: "malformed", kind: "malformed", unknown: true},
		{name: "oversized", kind: "oversized", unknown: true},
		{name: "wrong ref", kind: "wrong ref", unknown: true},
		{name: "missing refs", kind: "missing refs", unknown: true},
		{name: "missing portal", kind: "missing portal", unknown: true},
		{name: "changed sibling", kind: "changed sibling", unknown: true},
		{name: "duplicate portal", kind: "duplicate", unknown: true},
		{name: "canceled patch", kind: "cancel", unknown: true, canceled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var mu sync.Mutex
			var calls []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				call := r.Method + " " + r.URL.Path
				calls = append(calls, call)
				send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
				switch call {
				case "POST /login":
					http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "fixture-session", Path: "/"})
					http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "fixture-csrf", Path: "/"})
				case "GET " + systemPath:
					send(jsonObj{"portal_configuration": jsonObj{"sslkeyandcertificate_refs": []string{certsPath + "/" + old}, "http_port": 8080}})
				case "POST " + certsPath:
					var in struct{ Name string }
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.Name == "" {
						t.Error("bad stage")
					}
					send(jsonObj{"uuid": staged, "name": in.Name})
				case "PATCH " + systemPath:
					if r.Header.Get("X-CSRFToken") != "fixture-csrf" || r.Header.Get("X-Avi-Version") != "32.1.3" {
						t.Error("write auth changed")
					}
					var in map[string]map[string]obj
					if json.NewDecoder(r.Body).Decode(&in) != nil {
						t.Error("bad patch")
					}
					var refs []string
					p := in["replace"]["portal_configuration"]
					if json.Unmarshal(p["sslkeyandcertificate_refs"], &refs) != nil || len(refs) != 1 || !objectRefMatches(refs[0], staged) || string(p["http_port"]) != "8080" {
						t.Error("patch payload changed")
					}
					if tc.kind == "drop" || tc.kind == "cancel" {
						if tc.kind == "cancel" {
							cancel()
						}
						conn, _, err := w.(http.Hijacker).Hijack()
						if err == nil {
							_ = conn.Close()
						} else {
							t.Error("could not drop fixture")
						}
						return
					}
					if tc.status != 0 {
						w.Header().Set("Location", "/redirect")
						w.WriteHeader(tc.status)
						if tc.status != 201 {
							_, _ = io.WriteString(w, "private fixture")
							return
						}
					}
					reply := jsonObj{"portal_configuration": jsonObj{"http_port": 8080, "sslkeyandcertificate_refs": []string{certsPath + "/" + staged}}}
					pout := reply["portal_configuration"].(jsonObj)
					switch tc.kind {
					case "wrong ref":
						pout["sslkeyandcertificate_refs"] = []string{certsPath + "/" + old}
					case "missing refs":
						delete(pout, "sslkeyandcertificate_refs")
					case "missing portal":
						delete(reply, "portal_configuration")
					case "changed sibling":
						pout["http_port"] = 8081
					case "duplicate":
						_, _ = fmt.Fprintf(w, `{"portal_configuration":{},"portal_configuration":{"http_port":8080,"sslkeyandcertificate_refs":["%s"]}}`, certsPath+"/"+staged)
						return
					case "malformed":
						_, _ = io.WriteString(w, `{"portal_configuration":`)
						return
					case "truncate":
						w.Header().Set("Content-Length", "999")
						_, _ = io.WriteString(w, `{"portal_configuration":`)
						return
					case "oversized":
						send(reply)
						_, _ = io.WriteString(w, strings.Repeat(" ", (1<<20)+1))
						return
					}
					send(reply)
				case "POST /logout":
				default:
					t.Error("unexpected call")
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			d, err := New(testConfig(t, srv))
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.Canceled) != tc.canceled {
				t.Errorf("incorrect disposition: success=%t unknown=%t canceled=%t", err == nil, errors.Is(err, certpush.ErrOutcomeUnknown), errors.Is(err, context.Canceled))
			}
			if err != nil && strings.Contains(err.Error(), "private fixture") {
				t.Error("private detail leaked")
			}
			if err != nil && tc.status != 0 {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
					t.Error("safe status missing")
				}
			}
			mu.Lock()
			defer mu.Unlock()
			want := []string{"POST /login", "GET " + systemPath, "POST " + certsPath, "GET " + systemPath, "PATCH " + systemPath, "POST /logout"}
			if !reflect.DeepEqual(calls, want) {
				t.Errorf("unexpected trace: %v", calls)
			}
		})
	}
}

type portalTransport func(*http.Request) (*http.Response, error)

func (p portalTransport) RoundTrip(r *http.Request) (*http.Response, error) { return p(r) }

// Test exact dispatch and response boundaries with a synthetic transport
// that can return a buffered reply even after the context stops.
func TestPortalPatchBufferedCancellation(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		for _, kind := range []string{"before", "buffered success", "buffered refusal", "buffered failure", "opaque drop"} {
			t.Run(fmt.Sprintf("%s/deadline=%t", kind, deadline), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					marker := error(context.Canceled)
					if deadline {
						cancel()
						ctx, cancel = context.WithTimeout(t.Context(), time.Second)
						marker = context.DeadlineExceeded
					}
					defer cancel()
					stop := func() {
						if deadline {
							<-ctx.Done()
						} else {
							cancel()
						}
					}
					calls := 0
					client := &http.Client{Transport: portalTransport(func(r *http.Request) (*http.Response, error) {
						calls++
						if r.Body != nil {
							r.Body.Close()
						}
						if r.GetBody != nil {
							t.Error("PATCH body could be replayed")
						}
						stop()
						if kind == "opaque drop" {
							return nil, errors.New("private fixture")
						}
						status := 200
						if kind == "buffered refusal" {
							status = 403
						}
						if kind == "buffered failure" {
							status = 502
						}
						return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"portal_configuration":{}}`))}, nil
					})}
					req, err := http.NewRequestWithContext(ctx, "PATCH", "https://fixture.example.test"+systemPath, strings.NewReader("{}"))
					if err != nil {
						t.Fatal(err)
					}
					if kind == "before" {
						stop()
					}
					var out obj
					err = portalPatch(ctx, client, req, &out)
					unknown := kind == "buffered failure" || kind == "opaque drop"
					if (err == nil) != (kind == "buffered success") || errors.Is(err, certpush.ErrOutcomeUnknown) != unknown || errors.Is(err, marker) != (unknown || kind == "before") {
						t.Error("incorrect cancellation boundary")
					}
					want := 1
					if kind == "before" {
						want = 0
					}
					if calls != want {
						t.Error("incorrect dispatch count")
					}
				})
			})
		}
	}
}

func TestPortalPatchTrustFailure(t *testing.T) {
	privateCert := &x509.Certificate{DNSNames: []string{"private.test"}}
	for _, tc := range []struct {
		name   string
		reason error
		check  func(error) bool
	}{
		{"TLS", &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{privateCert}, Err: errors.New("private fixture")}, func(err error) bool {
			var v *tls.CertificateVerificationError
			return errors.As(err, &v) && len(v.UnverifiedCertificates) == 0 && v.Err != nil
		}},
		{"hostname", x509.HostnameError{Certificate: privateCert, Host: "private fixture"}, func(err error) bool {
			var v x509.HostnameError
			return errors.As(err, &v) && v.Host == "" && len(v.Certificate.DNSNames) == 0
		}},
		{"unknown CA pointer", &x509.UnknownAuthorityError{Cert: privateCert}, func(err error) bool { var v x509.UnknownAuthorityError; return errors.As(err, &v) && v.Cert == nil }},
	} {
		for _, wrapped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/wrapped=%t", tc.name, wrapped), func(t *testing.T) {
				calls := 0
				client := &http.Client{Transport: portalTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.Body != nil {
						r.Body.Close()
					}
					if wrapped {
						return nil, fmt.Errorf("private fixture: %w", tc.reason)
					}
					return nil, tc.reason
				})}
				req, err := http.NewRequestWithContext(t.Context(), "PATCH", "https://fixture.example.test"+systemPath, strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				var out obj
				err = portalPatch(t.Context(), client, req, &out)
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !tc.check(err) || strings.Contains(err.Error(), "private") || calls != 1 {
					t.Error("trust classification or privacy lost")
				}
			})
		}
	}
}
