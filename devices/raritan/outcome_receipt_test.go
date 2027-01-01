package raritan

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

func TestMutationReceiptDispositions(t *testing.T) {
	leaf, key := testcert.SelfSigned("pdu.example.test")
	input := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, tc := range []struct {
		name, step, body, media string
		status                  int
		unknown, success        bool
	}{
		{"upload internal error", uploadPath, "1", "", 200, true, false},
		{"upload refused pending", uploadPath, "2", "", 200, false, false},
		{"upload invalid key", uploadPath, "3", "", 200, false, false},
		{"upload redirect", uploadPath, "2", "", 307, true, false},
		{"upload timeout", uploadPath, "2", "", 408, true, false},
		{"upload throttle", uploadPath, "2", "", 429, true, false},
		{"upload server error", uploadPath, "2", "", 500, true, false},
		{"upload contradictory HTTP", uploadPath, "0", "", 403, true, false},
		{"upload internal under HTTP refusal", uploadPath, "1", "", 400, true, false},
		{"upload known refusal under HTTP refusal", uploadPath, "2", "", 400, false, false},
		{"upload noncanonical refusal", uploadPath, "+2", "", 400, true, false},
		{"upload leading zero refusal", uploadPath, "02", "", 400, true, false},
		{"upload overflowing numeric", uploadPath, "9999999999999999999999999999999999999", "", 400, true, false},
		{"upload malformed declared JSON", uploadPath, "fixture-private-response", "application/json", 403, true, false},
		{"upload ordinary HTTP refusal", uploadPath, "fixture-private-response", "text/plain", 403, false, false},
		{"upload empty declared JSON", uploadPath, "", "application/json", 403, true, false},
		{"activation valid", "/server_ssl_cert", `{"id":1,"jsonrpc":"2.0","result":{"_ret_":0},"error":null}`, "", 200, false, true},
		{"activation refusal", "/server_ssl_cert", `{"id":1,"result":{"_ret_":203}}`, "", 200, false, false},
		{"activation protocol refusal", "/server_ssl_cert", `{"id":1,"result":null,"error":{"code":-32602,"message":"fixture-private-response"}}`, "", 200, false, false},
		{"activation internal error", "/server_ssl_cert", `{"id":1,"error":{"code":-32603}}`, "", 200, true, false},
		{"activation unknown code", "/server_ssl_cert", `{"id":1,"result":{"_ret_":99999}}`, "", 200, true, false},
		{"activation duplicate id", "/server_ssl_cert", `{"id":2,"ID":1,"result":{"_ret_":0}}`, "", 200, true, false},
		{"activation duplicate result", "/server_ssl_cert", `{"id":1,"result":{"_ret_":203},"RESULT":{"_ret_":0}}`, "", 200, true, false},
		{"activation duplicate ret", "/server_ssl_cert", `{"id":1,"result":{"_ret_":203,"_RET_":0}}`, "", 200, true, false},
		{"activation result and error", "/server_ssl_cert", `{"id":1,"result":{"_ret_":0},"error":{"code":-32602}}`, "", 200, true, false},
		{"activation contradictory nested error", "/server_ssl_cert", `{"id":1,"result":{"_ret_":0,"error":"fixture-private-response"}}`, "", 200, true, false},
		{"activation missing code", "/server_ssl_cert", `{"id":1,"error":{"message":"fixture-private-response"}}`, "", 200, true, false},
		{"activation status contradiction", "/server_ssl_cert", `{"id":1,"result":{"_ret_":0},"http_status":500}`, "", 200, true, false},
		{"activation explicit false", "/server_ssl_cert", `{"id":1,"result":{"_ret_":0},"success":false}`, "", 200, true, false},
		{"activation positive refusal", "/server_ssl_cert", `{"id":1,"result":{"_ret_":203},"success":true}`, "", 200, true, false},
		{"activation malformed status", "/server_ssl_cert", `{"id":1,"result":{"_ret_":0},"status":{}}`, "", 200, true, false},
		{"activation contradictory HTTP", "/server_ssl_cert", `{"id":1,"result":{"_ret_":0}}`, "", 403, true, false},
		{"activation HTTP refusal", "/server_ssl_cert", `{"id":1,"error":{"code":-32602}}`, "", 403, false, false},
		{"activation internal under HTTP refusal", "/server_ssl_cert", `{"id":1,"error":{"code":-32603}}`, "", 400, true, false},
		{"activation missing ret under HTTP refusal", "/server_ssl_cert", `{"id":1,"result":{}}`, "", 400, true, false},
		{"activation missing code under HTTP refusal", "/server_ssl_cert", `{"error":{"message":"fixture-private-response"}}`, "", 400, true, false},
		{"activation version and incomplete error", "/server_ssl_cert", `{"jsonrpc":"2.0","error":{"message":"fixture-private-response"}}`, "", 400, true, false},
		{"activation unsupported HTTP metadata", "/server_ssl_cert", `{"id":1,"result":{"_ret_":0},"http_status":"ok"}`, "", 200, true, false},
		{"activation partial declared JSON", "/server_ssl_cert", "not JSON", "application/problem+json", 403, true, false},
		{"activation redirect", "/server_ssl_cert", "", "", 302, true, false},
		{"activation timeout", "/server_ssl_cert", "", "", 408, true, false},
		{"activation throttle", "/server_ssl_cert", "", "", 429, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Custom transport exposes exact request count and prevents any external
			// API traffic. Read-only served check points to a closed loopback port.
			d, e := New(Config{BaseURL: "https://127.0.0.1:1", Username: "fixture-user", Password: "fixture-private-secret"})
			if e != nil {
				t.Fatal(e)
			}
			d.settle = 10 * time.Millisecond
			var calls []string
			d.http.Transport = readbackTestTransport(func(r *http.Request) (*http.Response, error) {
				calls = append(calls, r.URL.RequestURI())
				if r.Body != nil {
					defer r.Body.Close()
				}
				if r.Method == http.MethodPost && r.GetBody != nil {
					t.Error("mutation request body replayable")
				}
				if r.URL.RequestURI() == tc.step {
					h := make(http.Header)
					if tc.media != "" {
						h.Set("Content-Type", tc.media)
					}
					if tc.status == 307 || tc.status == 302 {
						h.Set("Location", r.URL.String())
					}
					return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: h}, nil
				}
				if r.URL.RequestURI() == uploadPath {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("0"))}, nil
				}
				if r.URL.RequestURI() == pendingPath {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(leaf))}, nil
				}
				t.Error("unexpected repeated or cleanup call")
				return nil, errors.New("unexpected call")
			})
			e = d.Install(t.Context(), input)
			if (e == nil) != tc.success || errors.Is(e, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("wrong receipt disposition: %v", e)
			}
			want := 1
			if tc.step == "/server_ssl_cert" {
				want = 3
			}
			if len(calls) != want {
				t.Fatalf("wrong management request count %d", len(calls))
			}
			safeTree(t, e)
			if tc.status != 200 {
				var httpErr *httpx.StatusError
				if !errors.As(e, &httpErr) || httpErr.Code != tc.status {
					t.Fatalf("typed status lost: %v", e)
				}
			}
		})
	}
}

func safeTree(t *testing.T, e error) {
	t.Helper()
	if e == nil {
		return
	}
	if strings.Contains(e.Error(), "fixture-private-secret") || strings.Contains(e.Error(), "fixture-private-response") || strings.Contains(e.Error(), "https://127.0.0.1:1") {
		t.Fatal("raw device or transport details retained")
	}
	switch x := e.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range x.Unwrap() {
			safeTree(t, child)
		}
	case interface{ Unwrap() error }:
		safeTree(t, x.Unwrap())
	}
}

func TestCancellationBeforeAndAfterMutation(t *testing.T) {
	leaf, key := testcert.SelfSigned("pdu.example.test")
	for _, before := range []bool{true, false} {
		for _, step := range []string{uploadPath, "/server_ssl_cert"} {
			if before && step != "/server_ssl_cert" {
				continue
			}
			t.Run(fmt.Sprintf("%t/%s", before, step), func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				d, e := New(Config{BaseURL: "https://127.0.0.1:1", Username: "fixture-user", Password: "fixture-private-secret"})
				if e != nil {
					t.Fatal(e)
				}
				var calls int
				d.http.Transport = readbackTestTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.Body != nil {
						defer r.Body.Close()
					}
					if r.URL.RequestURI() == step && !before {
						cancel()
						return nil, fmt.Errorf("fixture-private-secret: %w", context.Canceled)
					}
					switch r.URL.RequestURI() {
					case uploadPath:
						return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("0"))}, nil
					case pendingPath:
						return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(leaf))}, nil
					default:
						t.Error("unexpected request")
						return nil, errors.New("unexpected request")
					}
				})
				if before {
					cancel()
				}
				e = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
				if !errors.Is(e, context.Canceled) || errors.Is(e, certpush.ErrOutcomeUnknown) == before {
					t.Fatalf("lost cancellation disposition: %v", e)
				}
				want := 1
				if before {
					want = 0
				} else if step == "/server_ssl_cert" {
					want = 3
				}
				if calls != want {
					t.Fatalf("wrong calls: %d", calls)
				}
				safeTree(t, e)
			})
		}
	}
}

func TestStrictPendingAndUploadPEM(t *testing.T) {
	leaf, key := testcert.SelfSigned("pdu.example.test")
	for _, bad := range []certpush.Certificate{
		{ChainPEM: leaf, KeyPEM: key},
		{CertPEM: append([]byte("junk\n"), leaf...), KeyPEM: key},
		{CertPEM: leaf, KeyPEM: append(append([]byte{}, key...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic")})...)},
	} {
		d, e := New(Config{BaseURL: "https://127.0.0.1:1", Username: "fixture-user", Password: "fixture-private-secret"})
		if e != nil {
			t.Fatal(e)
		}
		d.http.Transport = readbackTestTransport(func(*http.Request) (*http.Response, error) {
			t.Error("unsafe key/leaf reached upload")
			return nil, errors.New("unexpected call")
		})
		if e = d.Install(t.Context(), bad); e == nil {
			t.Fatal("unsafe upload accepted")
		}
	}
	for _, bad := range [][]byte{append([]byte("junk\n"), leaf...), append(append([]byte{}, leaf...), []byte("junk\n")...)} {
		d, e := New(Config{BaseURL: "https://127.0.0.1:1", Username: "fixture-user", Password: "fixture-private-secret"})
		if e != nil {
			t.Fatal(e)
		}
		var calls int
		d.http.Transport = readbackTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Body != nil {
				defer r.Body.Close()
			}
			if calls == 1 {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("0"))}, nil
			}
			if calls == 2 {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(bad))}, nil
			}
			t.Error("malformed pending readback authorized activation")
			return nil, errors.New("unexpected call")
		})
		e = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		if !errors.Is(e, certpush.ErrOutcomeUnknown) || calls != 2 {
			t.Fatalf("wrong pending outcome: %v", e)
		}
	}
}

func TestCancellationAfterConfirmedPendingReadbackDoesNotActivate(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	leaf, key := testcert.SelfSigned("pdu.example.test")
	d, e := New(Config{BaseURL: "https://127.0.0.1:1", Username: "fixture-user", Password: "fixture-private-secret"})
	if e != nil {
		t.Fatal(e)
	}
	var calls []string
	d.http.Transport = readbackTestTransport(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.URL.RequestURI())
		if r.Body != nil {
			defer r.Body.Close()
		}
		switch r.URL.RequestURI() {
		case uploadPath:
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("0"))}, nil
		case pendingPath:
			cancel()
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(leaf))}, nil
		default:
			t.Error("cancelled pending pair was activated or cleared")
			return nil, errors.New("unexpected mutation")
		}
	})
	e = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(e, context.Canceled) || !errors.Is(e, certpush.ErrOutcomeUnknown) || len(calls) != 2 || calls[0] != uploadPath || calls[1] != pendingPath {
		t.Fatalf("pending cancellation outcome: %v, calls %d", e, len(calls))
	}
}
