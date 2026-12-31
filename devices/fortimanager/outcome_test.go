package fortimanager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush"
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
				d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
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
		d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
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
			d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
				switch in.Method {
				case "add":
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
		})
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
