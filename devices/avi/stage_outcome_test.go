package avi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

const privateAviFixture = "fixture-private-controller-reply"

// Walk the complete error tree: neither the device's body nor a URL error
// wrapping private request data can be exposed even if a formatter is safe.
func assertSafeAviCallError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), privateAviFixture) || strings.Contains(devmsg.Safe(err), privateAviFixture) {
		t.Fatal("private detail in error tree")
	}
	var ue *url.Error
	var status *httpx.StatusError
	if errors.As(err, &ue) || (errors.As(err, &status) && status.Body != "") {
		t.Fatal("raw URL or response body remained in error tree")
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertSafeAviCallError(t, child)
		}
	case interface{ Unwrap() error }:
		assertSafeAviCallError(t, e.Unwrap())
	}
}

// Public API result: https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/sslkeyandcertificate/post/
// An unconfirmed persistent-object receipt is not evidence that the object
// was never created; no portal PATCH, lookup or deletion may follow.
func TestInstallStageReceiptOutcome(t *testing.T) {
	const staged = "sslkeyandcertificate-20200000-2000-3000-4000-000000000002"
	const old = "sslkeyandcertificate-10100000-2000-3000-4000-000000000001"
	leaf, key := testcert.SelfSigned("avi.example.test")
	for _, tc := range []struct {
		name, kind                 string
		code                       int
		unknown, success, canceled bool
	}{
		{name: "default finished", success: true},
		{name: "explicit finished", kind: "finished", success: true},
		{name: "legacy 201", code: 201, success: true},
		{name: "refused", code: 422},
		{name: "refused even with incomplete error body", kind: "short refusal", code: 403},
		{name: "timeout", code: 408, unknown: true},
		{name: "throttled", code: 429, unknown: true},
		{name: "server failure", code: 500, unknown: true},
		{name: "gateway", code: 503, unknown: true},
		{name: "redirect", code: 307, unknown: true},
		{name: "no receipt", code: 204, unknown: true},
		{name: "drop", kind: "drop", unknown: true},
		{name: "cancel after submit", kind: "cancel", unknown: true, canceled: true},
		{name: "malformed", kind: "malformed", unknown: true},
		{name: "truncated valid prefix", kind: "short", unknown: true},
		{name: "oversized", kind: "oversized", unknown: true},
		{name: "wrong name", kind: "wrong name", unknown: true},
		{name: "missing name", kind: "missing name", unknown: true},
		{name: "wrong UUID", kind: "wrong uuid", unknown: true},
		{name: "missing UUID", kind: "missing uuid", unknown: true},
		{name: "pending", kind: "pending", unknown: true},
		{name: "null status", kind: "null status", unknown: true},
		{name: "unknown status", kind: "bad status", unknown: true},
		{name: "duplicate name", kind: "duplicate name", unknown: true},
		{name: "case UUID alias", kind: "alias uuid", unknown: true},
		{name: "case status alias", kind: "alias status", unknown: true},
		{name: "null receipt", kind: "null", unknown: true},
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
					var input struct{ Name string }
					if json.NewDecoder(r.Body).Decode(&input) != nil || input.Name == "" || r.Header.Get("X-CSRFToken") != "fixture-csrf" {
						t.Error("stage request missing identity or auth")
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
					if tc.code != 0 {
						if tc.code == 307 {
							w.Header().Set("Location", certsPath)
						}
						if tc.kind == "short refusal" {
							w.Header().Set("Content-Length", "500")
						}
						w.WriteHeader(tc.code)
						if tc.code != 201 {
							if tc.code != 204 {
								_, _ = io.WriteString(w, privateAviFixture)
							}
							return
						}
					}
					reply := jsonObj{"uuid": staged, "name": input.Name}
					switch tc.kind {
					case "finished":
						reply["status"] = "SSL_CERTIFICATE_FINISHED"
					case "pending":
						reply["status"] = "SSL_CERTIFICATE_PENDING"
					case "null status":
						reply["status"] = nil
					case "bad status":
						reply["status"] = privateAviFixture
					case "wrong name":
						reply["name"] = privateAviFixture
					case "missing name":
						delete(reply, "name")
					case "wrong uuid":
						reply["uuid"] = privateAviFixture
					case "missing uuid":
						delete(reply, "uuid")
					case "alias uuid":
						reply["UUID"] = staged
					case "alias status":
						reply["Status"] = "SSL_CERTIFICATE_PENDING"
					case "duplicate name":
						_, _ = fmt.Fprintf(w, `{"name":"%s","name":"%s","uuid":"%s"}`, privateAviFixture, input.Name, staged)
						return
					case "malformed":
						_, _ = io.WriteString(w, "{"+privateAviFixture)
						return
					case "null":
						_, _ = io.WriteString(w, "null")
						return
					case "short":
						b, _ := json.Marshal(reply)
						w.Header().Set("Content-Length", strconv.Itoa(len(b)+100))
						_, _ = w.Write(b)
						return
					case "oversized":
						send(reply)
						_, _ = io.WriteString(w, strings.Repeat(" ", 1<<20))
						return
					}
					send(reply)
				case "PATCH " + systemPath:
					send(jsonObj{"portal_configuration": jsonObj{"sslkeyandcertificate_refs": []string{certsPath + "/" + staged}, "http_port": 8080}})
				case "POST /logout":
				default:
					t.Error("unexpected call after stage receipt")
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
				t.Fatalf("wrong stage disposition: %v", err)
			}
			if !tc.success && tc.kind != "drop" && tc.kind != "cancel" {
				wantCode := tc.code
				if wantCode == 0 {
					wantCode = 200
				}
				var hs *httpx.StatusError
				if !errors.As(err, &hs) || hs.Code != wantCode {
					t.Fatal("safe HTTP status missing")
				}
			}
			assertSafeAviCallError(t, err)
			mu.Lock()
			defer mu.Unlock()
			want := []string{"POST /login", "GET " + systemPath, "POST " + certsPath}
			if tc.success {
				want = append(want, "GET "+systemPath, "PATCH "+systemPath)
			}
			want = append(want, "POST /logout")
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("unexpected request sequence: %v", calls)
			}
		})
	}
}

// Fixture transport provides local cancellation and transport boundaries
// without an actual controller. No body replay material is retained.
func TestStageCallTypedTransportAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		err                   error
		code                  int
		before, late, unknown bool
	}{
		{name: "before", before: true},
		{name: "dial", err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}},
		{name: "DNS", err: &net.DNSError{Err: privateAviFixture, Name: privateAviFixture, IsNotFound: true}},
		{name: "trust", err: &tls.CertificateVerificationError{Err: errors.New(privateAviFixture)}},
		{name: "connection reset", err: syscall.ECONNRESET, unknown: true},
		{name: "opaque", err: errors.New(privateAviFixture), unknown: true},
		{name: "buffered refusal with late cancellation", code: 403, late: true},
		{name: "buffered server failure with late cancellation", code: 500, late: true, unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.before {
				cancel()
			}
			jar, _ := cookiejar.New(nil)
			d := &Device{origin: "https://fixture.example.test", cfg: Config{APIVersion: "32.1.3"}}
			calls := 0
			h := &http.Client{Jar: jar, Transport: portalTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.GetBody != nil {
					t.Error("mutating request retains replay material")
				}
				if tc.late {
					cancel()
				}
				if tc.err != nil {
					return nil, tc.err
				}
				return &http.Response{StatusCode: tc.code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(privateAviFixture)), Request: req}, nil
			})}
			var out obj
			err := d.call(ctx, h, http.MethodPost, certsPath, "stage portal certificate", jsonObj{"name": "fixture"}, &out)
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || calls != map[bool]int{true: 0, false: 1}[tc.before] {
				t.Fatalf("wrong stage boundary: %v (calls %d)", err, calls)
			}
			wantCancel := tc.before || (tc.late && tc.unknown)
			if errors.Is(err, context.Canceled) != wantCancel {
				t.Fatal("caller cancellation disposition missing or overrode definite reply")
			}
			if tc.err == syscall.ECONNRESET && !errors.Is(err, syscall.ECONNRESET) {
				t.Fatal("reset marker missing")
			}
			if tc.code != 0 {
				var hs *httpx.StatusError
				if !errors.As(err, &hs) || hs.Code != tc.code {
					t.Fatal("status marker missing")
				}
			}
			assertSafeAviCallError(t, err)
		})
	}
}

func TestAviReadFailuresPreserveTypeWithoutMutationDisposition(t *testing.T) {
	for _, tc := range []struct {
		code  int
		cause error
	}{
		{code: 403},
		{code: 503},
		{cause: io.ErrUnexpectedEOF},
		{cause: context.DeadlineExceeded},
	} {
		t.Run(fmt.Sprintf("code=%d/cause=%v", tc.code, tc.cause), func(t *testing.T) {
			d := &Device{origin: "https://fixture.example.test", cfg: Config{APIVersion: "32.1.3"}}
			h := &http.Client{Transport: portalTransport(func(req *http.Request) (*http.Response, error) {
				if tc.cause != nil {
					return nil, tc.cause
				}
				return &http.Response{StatusCode: tc.code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(privateAviFixture)), Request: req}, nil
			})}
			var out obj
			err := d.call(t.Context(), h, http.MethodGet, systemPath, "read portal settings", nil, &out)
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("read failure misclassified: %v", err)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatal("read cause lost")
			}
			if tc.code != 0 {
				var hs *httpx.StatusError
				if !errors.As(err, &hs) || hs.Code != tc.code {
					t.Fatal("status lost")
				}
			}
			assertSafeAviCallError(t, err)
		})
	}
}
