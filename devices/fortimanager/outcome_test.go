package fortimanager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// All receipts in these tests are synthetic. The documented FortiManager
// status code, exact ID and resource URL identify the requested operation.
// https://community.fortinet.com/fortimanager-27/technical-tip-using-fortimanager-fortianalyzer-api-113174
func rpcFixtureReply(in input, code int) string {
	return fmt.Sprintf(`{"id":%d,"result":[{"url":%q,"status":{"code":%d}}]}`, in.ID, in.Params[0].URL, code)
}

func rpcFixture(t *testing.T, handler func(input) (*http.Response, error)) (*Device, *[]string) {
	t.Helper()
	d, e := New(Config{BaseURL: "https://fmg.example.test", Token: token, AllowLeafOnly: true})
	if e != nil {
		t.Fatal(e)
	}
	var calls []string
	d.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		var in input
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Params) != 1 {
			t.Fatal("invalid synthetic request")
		}
		calls = append(calls, in.Method)
		return handler(in)
	})
	return d, &calls
}
func rpcFixtureHTTP(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
}

func TestFortiManagerMutationOutcomes(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, method := range []string{"add", "set"} {
		for _, tc := range []struct {
			name    string
			status  int
			reply   func(input) string
			cause   error
			unknown bool
		}{
			{"opaque response loss", 0, nil, errors.New("fixture-private-detail"), true},
			{"server failure", 500, func(in input) string { return rpcFixtureReply(in, -10) }, nil, true},
			{"intermediary timeout", 408, func(in input) string { return "fixture-private-detail" }, nil, true},
			{"intermediary throttle", 429, func(in input) string { return "fixture-private-detail" }, nil, true},
			{"intermediary redirect", 307, func(in input) string { return "fixture-private-detail" }, nil, true},
			{"malformed JSON refusal", 403, func(in input) string { return rpcFixtureReply(in, 0)[:10] }, nil, true},
			{"duplicate JSON refusal", 403, func(in input) string {
				return strings.Replace(rpcFixtureReply(in, 0), `"code":0`, `"code":-10,"code":0`, 1)
			}, nil, true},
			{"non-200 success", 204, func(input) string { return "" }, nil, true},
			{"permission HTTP refusal", 403, func(input) string { return "fixture-private-detail" }, nil, false},
			{"unknown HTTP RPC status", 403, func(in input) string { return rpcFixtureReply(in, -99) }, nil, true},
			{"contradictory HTTP refusal", 403, func(in input) string { return rpcFixtureReply(in, 0) }, nil, true},
			{"unknown RPC status", 200, func(in input) string { return rpcFixtureReply(in, -99) }, nil, true},
			{"no RPC status", 200, func(in input) string { return fmt.Sprintf(`{"id":%d,"result":[{"url":%q}]}`, in.ID, in.Params[0].URL) }, nil, true},
			{"wrong ID", 200, func(in input) string {
				return strings.Replace(rpcFixtureReply(in, 0), fmt.Sprintf(`"id":%d`, in.ID), `"id":99`, 1)
			}, nil, true},
			{"wrong URL", 200, func(in input) string { return strings.Replace(rpcFixtureReply(in, 0), in.Params[0].URL, "/wrong", 1) }, nil, true},
			{"duplicate ID", 200, func(in input) string { return strings.Replace(rpcFixtureReply(in, 0), `{"id":`, `{"id":99,"id":`, 1) }, nil, true},
			{"duplicate code", 200, func(in input) string {
				return strings.Replace(rpcFixtureReply(in, 0), `"code":0`, `"code":-10,"code":0`, 1)
			}, nil, true},
			{"case-conflicting code", 200, func(in input) string {
				return strings.Replace(rpcFixtureReply(in, 0), `"code":0`, `"Code":-10,"code":0`, 1)
			}, nil, true},
			{"contradictory RPC error", 200, func(in input) string {
				return strings.Replace(rpcFixtureReply(in, 0), `{"id":`, `{"error":{"code":-11},"id":`, 1)
			}, nil, true},
			{"contradictory mixed-case RPC error", 200, func(in input) string {
				return strings.Replace(rpcFixtureReply(in, 0), `{"id":`, `{"Error":{"code":-11},"id":`, 1)
			}, nil, true},
			{"contradictory uppercase RPC error", 200, func(in input) string {
				return strings.Replace(rpcFixtureReply(in, 0), `{"id":`, `{"ERROR":{"code":-11},"id":`, 1)
			}, nil, true},
			{"trailing object", 200, func(in input) string { return rpcFixtureReply(in, 0) + `{}` }, nil, true},
			{"oversized response", 200, func(in input) string { return rpcFixtureReply(in, 0) + strings.Repeat(" ", 256<<10) }, nil, true},
			{"truncated receipt", 200, func(in input) string { return rpcFixtureReply(in, 0)[:10] }, nil, true},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				var staged string
				d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
					if in.Method == "add" {
						staged = in.Params[0].Data["name"]
					}
					if in.Method != method {
						return rpcFixtureHTTP(200, rpcFixtureReply(in, 0)), nil
					}
					if tc.cause != nil {
						return nil, tc.cause
					}
					return rpcFixtureHTTP(tc.status, tc.reply(in)), nil
				})
				err := d.Install(t.Context(), cert)
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || strings.Contains(err.Error(), "fixture-private-detail") || strings.Contains(err.Error(), token) {
					t.Fatalf("unexpected disposition: %v", err)
				}
				if tc.cause != nil && errors.Is(err, tc.cause) {
					t.Fatal("opaque transport cause exposed")
				}
				assertSafeRPCErrorTree(t, err)
				assertRetainedStage(t, err, staged)
				if tc.status != 0 && tc.status != 200 {
					var status *httpx.StatusError
					if !errors.As(err, &status) || status.Code != tc.status {
						t.Fatalf("lost HTTP status: %v", err)
					}
				}
				want := []string{"add"}
				if method == "set" {
					want = append(want, "set")
				}
				if !slices.Equal(*calls, want) {
					t.Fatalf("unexpected request sequence %v, want %v", *calls, want)
				}
			})
		}
	}
}

func TestFortiManagerPreDispatchCancellation(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, cancelBefore := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		var staged string
		d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
			staged = in.Params[0].Data["name"]
			cancel()
			return rpcFixtureHTTP(200, rpcFixtureReply(in, 0)), nil
		})
		if cancelBefore {
			cancel()
		}
		err := d.Install(ctx, cert)
		cancel()
		want := []string{"add"}
		if cancelBefore {
			want = nil
		}
		if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) || !slices.Equal(*calls, want) {
			t.Fatalf("pre-dispatch cancellation: %v; calls %v", err, *calls)
		}
		if !cancelBefore {
			assertRetainedStage(t, err, staged)
		}
	}
}

func TestFortiManagerReadbackConflictStopsCleanup(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
		switch in.Method {
		case "add":
			return rpcFixtureHTTP(200, rpcFixtureReply(in, 0)), nil
		case "set":
			return rpcFixtureHTTP(200, rpcFixtureReply(in, -10)), nil
		case "get":
			return rpcFixtureHTTP(200, fmt.Sprintf(`{"id":%d,"result":[{"url":%q,"status":{"code":0},"data":{"admin_server_cert":"fixture-new","admin_server_cert":"fixture-old"}}]}`, in.ID, in.Params[0].URL)), nil
		default:
			t.Fatal("unexpected delete after ambiguous readback")
			return nil, nil
		}
	})
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "cleanup not confirmed") || !slices.Equal(*calls, []string{"add", "set", "get"}) {
		t.Fatalf("unexpected disposition %v; sequence %v", err, *calls)
	}
}

// The caller can time out after the admin-certificate set has been sent.
// The remote mutation may already have happened, so cancellation is not an
// explicit refusal and must not trigger another set or a staged-object delete.
func TestFortiManagerCancellationAfterSetDispatch(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	for _, tc := range []struct {
		name  string
		cause error
		body  bool
	}{
		{"cancelled", context.Canceled, false},
		{"EOF", fmt.Errorf("fixture-private-detail: %w", io.EOF), false},
		{"body EOF", io.ErrUnexpectedEOF, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var staged string
			d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
				switch in.Method {
				case "add":
					staged = in.Params[0].Data["name"]
					return rpcFixtureHTTP(200, rpcFixtureReply(in, 0)), nil
				case "set":
					cancel()
					if tc.body {
						return &http.Response{StatusCode: 403, Body: truncatedStageReply{}}, nil
					}
					return nil, tc.cause
				default:
					t.Fatalf("unexpected request after cancellation: %s", in.Method)
					return nil, nil
				}
			})
			err := d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, context.Canceled) || !errors.Is(err, certpush.ErrOutcomeUnknown) ||
				!slices.Equal(*calls, []string{"add", "set"}) {
				t.Fatalf("post-dispatch cancellation: %v; calls %v", err, *calls)
			}
			assertSafeRPCErrorTree(t, err)
			assertRetainedStage(t, err, staged)
		})
	}
}

func assertRetainedStage(t *testing.T, err error, staged string) {
	t.Helper()
	if !strings.HasPrefix(staged, "certpush-") {
		t.Fatal("missing generated stage")
	}
	for _, message := range []string{err.Error(), devmsg.Safe(err)} {
		if !strings.Contains(message, staged) || !strings.Contains(message, "inspect the active alias before retrying") ||
			!strings.Contains(message, "unless verified unused") {
			t.Fatalf("missing safe stage retention guidance: %s", message)
		}
	}
}

func assertSafeRPCErrorTree(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, secret := range []string{"fixture-private-detail", token, "fmg.example.test"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatal("unsafe error tree")
		}
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertSafeRPCErrorTree(t, child)
		}
	case interface{ Unwrap() error }:
		assertSafeRPCErrorTree(t, e.Unwrap())
	}
}

// A malformed alias must not be converted into a different valid-looking
// alias by encoding/json's invalid-UTF8 replacement behavior.
func TestFortiManagerMalformedAliasStopsCleanup(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	var staged string
	d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
		switch in.Method {
		case "add":
			staged = in.Params[0].Data["name"]
			return rpcFixtureHTTP(200, rpcFixtureReply(in, 0)), nil
		case "set":
			return rpcFixtureHTTP(200, rpcFixtureReply(in, -10)), nil
		case "get":
			body := fmt.Sprintf(`{"id":%d,"result":[{"url":%q,"status":{"code":0},"data":{"admin_server_cert":"%s%s"}}]}`, in.ID, in.Params[0].URL, staged, string([]byte{0xff}))
			return rpcFixtureHTTP(200, body), nil
		default:
			t.Fatal("unexpected cleanup after malformed alias")
			return nil, nil
		}
	})
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "cleanup not confirmed") ||
		!slices.Equal(*calls, []string{"add", "set", "get"}) {
		t.Fatalf("malformed alias cleanup: %v; calls %v", err, *calls)
	}
}

// Exact -10/-11 receipts already count as explicit refusals with compatible
// HTTP error status under the existing RPC classification. Preserve both
// facts so inactive readback can permit cleanup of just the fresh object.
func TestFortiManagerCompatibleHTTPRefusalCleanup(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	for _, tc := range []struct {
		name                  string
		status, code          int
		active, deleteFails   bool
		absent, malformed     bool
		cancelSet, cancelRead bool
		want                  []string
	}{
		{name: "invalid data", status: 400, code: -10, want: []string{"add", "set", "get", "delete"}},
		{name: "no permission", status: 403, code: -11, want: []string{"add", "set", "get", "delete"}},
		{name: "selected fresh alias", status: 403, code: -11, active: true, want: []string{"add", "set", "get"}},
		{name: "missing active readback", status: 400, code: -10, absent: true, want: []string{"add", "set", "get"}},
		{name: "malformed active readback", status: 403, code: -11, malformed: true, want: []string{"add", "set", "get"}},
		{name: "cleanup failed", status: 403, code: -11, deleteFails: true, want: []string{"add", "set", "get", "delete"}},
		{name: "cancelled after set", status: 403, code: -11, cancelSet: true, want: []string{"add", "set"}},
		{name: "cancelled before delete", status: 403, code: -11, cancelRead: true, want: []string{"add", "set", "get"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var staged string
			d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
				p := in.Params[0]
				switch in.Method {
				case "add":
					staged = p.Data["name"]
				case "set":
					if p.URL != adminPath || p.Data["admin_server_cert"] != staged {
						t.Fatal("unexpected active alias change")
					}
					if tc.cancelSet {
						cancel()
					}
					return rpcFixtureHTTP(tc.status, rpcFixtureReply(in, tc.code)), nil
				case "get":
					if p.URL != adminPath || !slices.Equal(p.Fields, []string{"admin_server_cert"}) {
						t.Fatal("unexpected active alias lookup")
					}
					alias := "fixture-old"
					if tc.active {
						alias = strings.ToUpper(staged)
					}
					if tc.cancelRead {
						cancel()
					}
					if tc.absent {
						return rpcFixtureHTTP(200, rpcFixtureReply(in, 0)), nil
					}
					if tc.malformed {
						alias = string([]byte{0xff})
					}
					body := fmt.Sprintf(`{"id":%d,"result":[{"url":%q,"status":{"code":0},"data":{"admin_server_cert":"%s"}}]}`, in.ID, p.URL, alias)
					return rpcFixtureHTTP(200, body), nil
				case "delete":
					if p.URL != localPath+"/"+staged || len(p.Data) != 0 {
						t.Fatal("cleanup not scoped to the stage")
					}
					if tc.deleteFails {
						return nil, errors.New("fixture-private-detail")
					}
				default:
					t.Fatal("unexpected RPC method")
				}
				return rpcFixtureHTTP(200, rpcFixtureReply(in, 0)), nil
			})
			err := d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			var status *httpx.StatusError
			var refusal *rpcRefusal
			if err == nil || !errors.As(err, &status) || status.Code != tc.status ||
				(!tc.cancelSet && (!errors.As(err, &refusal) || refusal.code != tc.code)) ||
				errors.Is(err, certpush.ErrOutcomeUnknown) != tc.active || !slices.Equal(*calls, tc.want) {
				t.Fatalf("unexpected disposition %v; calls %v", err, *calls)
			}
			assertSafeRPCErrorTree(t, err)
			if len(tc.want) != 4 || tc.deleteFails {
				assertRetainedStage(t, err, staged)
			} else if strings.Contains(err.Error(), "cleanup not confirmed") {
				t.Fatal("confirmed fresh-stage removal reported as unconfirmed")
			}
		})
	}
}

// An incomplete answer can be followed by the established served-leaf
// check, but not by another write or by deletion without explicit refusal.
func TestFortiManagerLostSetRetainsStage(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("served-leaf verification must not send an RPC")
	}))
	defer server.Close()
	var staged string
	d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
		switch in.Method {
		case "add":
			staged = in.Params[0].Data["name"]
			return rpcFixtureHTTP(200, rpcFixtureReply(in, 0)), nil
		case "set":
			return nil, fmt.Errorf("fixture-private-detail: %w", io.EOF)
		default:
			t.Fatal("unexpected RPC after lost set answer")
			return nil, nil
		}
	})
	d.addr = server.Listener.Addr().String()
	d.settle = 100 * time.Millisecond
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, io.EOF) ||
		!errors.Is(err, errDropped) || !strings.Contains(err.Error(), "the new certificate isn't served") ||
		!slices.Equal(*calls, []string{"add", "set"}) {
		t.Fatalf("unexpected disposition %v; calls %v", err, *calls)
	}
	assertSafeRPCErrorTree(t, err)
	assertRetainedStage(t, err, staged)
}

// A proven staging refusal never acknowledged creation of an object and
// must not call set or delete, regardless of compatible HTTP status.
func TestFortiManagerExplicitStageRefusal(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	for _, status := range []int{200, 400, 403} {
		for _, code := range []int{-10, -11} {
			t.Run(fmt.Sprintf("%d/%d", status, code), func(t *testing.T) {
				d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
					if in.Method != "add" {
						t.Fatal("unexpected request after refused stage")
					}
					return rpcFixtureHTTP(status, rpcFixtureReply(in, code)), nil
				})
				err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
				var refused *rpcRefusal
				var gotHTTP *httpx.StatusError
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.As(err, &refused) ||
					refused.code != code || !slices.Equal(*calls, []string{"add"}) ||
					strings.Contains(err.Error(), "cleanup not confirmed") {
					t.Fatalf("unexpected disposition %v; calls %v", err, *calls)
				}
				if status != 200 && (!errors.As(err, &gotHTTP) || gotHTTP.Code != status) {
					t.Fatalf("lost HTTP status: %v", err)
				}
				assertSafeRPCErrorTree(t, err)
			})
		}
	}
}
