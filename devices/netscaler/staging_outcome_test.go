package netscaler

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// The documented systemfile add returns 201. The synthetic fixture applies
// an ambiguous upload before dropping or corrupting its receipt. No
// subsequent pair operation, replay or deletion is safe.
// https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/api-reference/configuration/systemfile.html
func TestInitialStagingOutcomes(t *testing.T) {
	const name = "fixture-private-pair"
	const detail = "fixture-private-response"
	leaf, key := testcert.SelfSigned("server.example.test")
	for _, index := range []int{0, 1} {
		t.Run(fmt.Sprintf("upload-%d", index), func(t *testing.T) {
			for _, tc := range []struct {
				name, body, fault                     string
				status                                int
				unknown, refused, canceled, attempted bool
			}{
				{name: "lost reply", fault: "transport", unknown: true, attempted: true},
				{name: "same host redirect", status: 307, unknown: true, attempted: true},
				{name: "see other", status: 303, unknown: true, attempted: true},
				{name: "accepted asynchronously", status: 202, unknown: true, attempted: true},
				{name: "mixed status", status: 207, body: `{"errorcode":0,"batchapi":[{"errorcode":269}]}`, unknown: true, attempted: true},
				{name: "malformed success", status: 201, body: detail, unknown: true, attempted: true},
				{name: "missing success code", status: 201, body: `{}`, unknown: true, attempted: true},
				{name: "nonzero success", status: 201, body: `{"errorcode":269}`, unknown: true, attempted: true},
				{name: "timeout status", status: 408, body: `{"errorcode":269}`, unknown: true, attempted: true},
				{name: "throttled status", status: 429, body: `{"errorcode":269,"severity":"ERROR"}`, unknown: true, attempted: true},
				{name: "gateway status", status: 503, body: `{"errorcode":269}`, unknown: true, attempted: true},
				{name: "explicit refusal", status: 403, body: `{"errorcode":269,"severity":"ERROR","message":"fixture-private-response"}`, refused: true, attempted: true},
				{name: "explicit NITRO refusal", status: 599, body: `{"errorcode":269,"severity":"ERROR"}`, refused: true, attempted: true},
				{name: "contradictory refusal", status: 403, body: `{"errorcode":269,"severity":"NONE"}`, unknown: true, attempted: true},
				{name: "incomplete success", status: 201, fault: "truncated", unknown: true, attempted: true},
				{name: "oversized success", status: 201, fault: "oversize", unknown: true, attempted: true},
				{name: "buffered canceled ambiguity", status: 503, fault: "cancel", unknown: true, canceled: true, attempted: true},
				{name: "before dispatch cancel", fault: "pre-cancel", canceled: true},
				{name: "custom trust uncertain", fault: "trust", unknown: true, attempted: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					srv, f := fake(t, map[string]map[string]string{name: {"cert": "old.crt", "key": "old.key"}})
					crtName, keyName := name+"-20270301-000000.crt", name+"-20270301-000000.key"
					// Same-second names can already exist; the failure path
					// must not delete either on an ownership assumption.
					f.files[crtName] = "pre-existing certificate"
					f.files[keyName] = "pre-existing key"
					calls := 0
					if tc.fault == "pre-cancel" && index == 0 {
						cancel()
					}
					client := &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
						calls++
						if r.Method != http.MethodPost || r.URL.Path != "/nitro/v1/config/systemfile" {
							t.Fatal("unexpected pair operation, replay or cleanup")
						}
						if r.GetBody != nil {
							t.Error("initial upload replayable")
						}
						if calls == index+1 && tc.fault != "pre-cancel" {
							if tc.unknown {
								w := httptest.NewRecorder()
								srv.Config.Handler.ServeHTTP(w, r)
							}
							_ = r.Body.Close()
							switch tc.fault {
							case "transport":
								return nil, fmt.Errorf("%s: %w", detail, io.ErrUnexpectedEOF)
							case "trust":
								return nil, &tls.CertificateVerificationError{Err: errors.New(detail)}
							case "cancel":
								cancel()
							}
							body := tc.body
							if tc.fault == "oversize" {
								body = strings.Repeat("x", maxPairReply+1)
							}
							resp := pairReply(r, tc.status, body)
							if tc.status >= 300 && tc.status < 400 {
								resp.Header.Set("Location", "/nitro/v1/config/systemfile")
							}
							if tc.fault == "truncated" {
								resp.Body = pairFaultBody{fmt.Errorf("%s: %w", detail, io.ErrUnexpectedEOF)}
							}
							return resp, nil
						}
						w := httptest.NewRecorder()
						srv.Config.Handler.ServeHTTP(w, r)
						if tc.fault == "pre-cancel" && calls == index {
							cancel()
						}
						resp := w.Result()
						resp.Request = r
						return resp, nil
					})}
					d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "nsroot", Password: "pw", CertKey: name, Save: true, now: at, HTTPClient: client})
					if err != nil {
						t.Fatal(err)
					}
					err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
					var refusal interface{ DeviceRefused() }
					if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.As(err, &refusal) != tc.refused || errors.Is(err, context.Canceled) != tc.canceled {
						t.Errorf("wrong staging disposition: %v", err)
					}
					if !strings.Contains(err.Error(), "server-pair change was not attempted") {
						t.Error("missing staging recovery boundary")
					}
					assertPairSafe(t, err)
					wantCalls := index
					if tc.attempted {
						wantCalls++
					}
					if calls != wantCalls {
						t.Errorf("unexpected request count: %d", calls)
					}
					if tc.status != 0 {
						var status *httpx.StatusError
						if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
							t.Error("missing safe status")
						}
					}
					if f.certkeys[name]["cert"] != "old.crt" || f.certkeys[name]["key"] != "old.key" {
						t.Error("server pair changed after staging failure")
					}
					if f.files[crtName] == "" || f.files[keyName] == "" {
						t.Error("timestamp-derived files were deleted")
					}
					if tc.unknown && index == 1 && f.files[keyName] != string(key) {
						t.Error("possibly staged key not retained")
					}
				})
			}
		})
	}
}

func TestPrePairLookupFailureRetainsStagedFiles(t *testing.T) {
	const name = "fixture-private-pair"
	for _, cancelLookup := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		srv, f := fake(t, map[string]map[string]string{name: {"cert": "old.crt", "key": "old.key"}})
		leaf, key := testcert.SelfSigned("server.example.test")
		calls := 0
		client := &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls <= 2 && r.Method == http.MethodPost && r.URL.Path == "/nitro/v1/config/systemfile" {
				w := httptest.NewRecorder()
				srv.Config.Handler.ServeHTTP(w, r)
				resp := w.Result()
				resp.Request = r
				return resp, nil
			}
			if calls != 3 || r.Method != http.MethodGet {
				t.Fatal("lookup failure triggered mutation or cleanup")
			}
			if cancelLookup {
				cancel()
				return nil, fmt.Errorf("fixture-private-lookup: %w", context.Canceled)
			}
			return pairReply(r, 403, `{"errorcode":269,"message":"fixture-private-lookup"}`), nil
		})}
		d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "nsroot", Password: "pw", CertKey: name, Save: true, now: at, HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		cancel()
		if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || errors.Is(err, context.Canceled) != cancelLookup || calls != 3 {
			t.Error("wrong pre-pair failure disposition")
		}
		assertPairSafe(t, err)
		if !strings.Contains(err.Error(), "server-pair change was not attempted") || f.files[name+"-20270301-000000.crt"] != string(leaf) || f.files[name+"-20270301-000000.key"] != string(key) {
			t.Error("staging or recovery boundary not preserved")
		}
	}
}

// The specific pre-pair lookup must establish either the actual named
// record or authoritative NITRO absence before a write can be selected.
// These are locally authored receipts, not device recordings.
func TestPrePairLookupReceipts(t *testing.T) {
	const name = "fixture-private-pair"
	for _, tc := range []struct {
		name, body, fault string
		status            int
		create, success   bool
	}{
		{name: "bare 404", status: 404},
		{name: "wrong missing code", status: 599, body: `{"errorcode":269,"severity":"ERROR"}`},
		{name: "contradictory missing receipt", status: 599, body: `{"errorcode":1540,"severity":"NONE"}`},
		{name: "missing plus record", status: 404, body: fmt.Sprintf(`{"errorcode":1540,"sslcertkey":[{"certkey":%q,"cert":"old.crt"}]}`, name)},
		{name: "empty body", status: 200},
		{name: "empty object", status: 200, body: `{}`},
		{name: "empty resource list", status: 200, body: `{"errorcode":0,"sslcertkey":[]}`},
		{name: "nonmatching row", status: 200, body: `{"sslcertkey":[{"certkey":"other","cert":"old.crt"}]}`},
		{name: "duplicate records", status: 200, body: fmt.Sprintf(`{"sslcertkey":[{"certkey":%q,"cert":"old.crt"},{"certkey":%q,"cert":"other.crt"}]}`, name, name)},
		{name: "duplicate row key", status: 200, body: fmt.Sprintf(`{"sslcertkey":[{"certkey":"other","CERTKEY":%q,"cert":"old.crt"}]}`, name)},
		{name: "missing certificate reference", status: 200, body: fmt.Sprintf(`{"sslcertkey":[{"certkey":%q}]}`, name)},
		{name: "malformed", status: 200, body: "fixture-private-malformed"},
		{name: "truncated receipt", status: 200, fault: "truncated"},
		{name: "redirect", status: 307},
		{name: "authoritative absence selects create", status: 599, body: `{"errorcode":1540,"severity":"ERROR"}`, create: true, success: true},
		{name: "specific resource selects update", status: 200, body: fmt.Sprintf(`{"sslcertkey":[{"certkey":%q,"cert":"old.crt","key":"old.key"}]}`, name), success: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf, key := testcert.SelfSigned("server.example.test")
			var existing map[string]map[string]string
			if !tc.create {
				existing = map[string]map[string]string{name: {"cert": "old.crt", "key": "old.key"}}
			}
			srv, f := fake(t, existing)
			calls := 0
			client := &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				switch calls {
				case 1, 2:
					if r.Method != http.MethodPost || r.URL.Path != "/nitro/v1/config/systemfile" {
						t.Fatal("wrong stage request")
					}
				case 3:
					if r.Method != http.MethodGet || r.URL.Path != "/nitro/v1/config/sslcertkey/"+name {
						t.Fatal("wrong lookup request")
					}
					reply := pairReply(r, tc.status, tc.body)
					if tc.status >= 300 && tc.status < 400 {
						reply.Header.Set("Location", "/nitro/v1/config/sslcertkey/other")
					}
					if tc.fault == "truncated" {
						reply.Body = pairFaultBody{fmt.Errorf("fixture-private-read: %w", io.ErrUnexpectedEOF)}
					}
					return reply, nil
				case 4:
					if !tc.success || r.Method != http.MethodPost || r.URL.Path != "/nitro/v1/config/sslcertkey" || (r.URL.Query().Get("action") == "update") == tc.create {
						t.Fatal("lookup did not establish permission for the selected pair write")
					}
				default:
					t.Fatal("unexpected pair replay or cleanup")
				}
				w := httptest.NewRecorder()
				srv.Config.Handler.ServeHTTP(w, r)
				reply := w.Result()
				reply.Request = r
				return reply, nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "nsroot", Password: "pw", CertKey: name, Save: false, now: at, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Errorf("wrong pre-pair disposition: %v", err)
			}
			if tc.success {
				if calls != 4 || f.certkeys[name]["cert"] != name+"-20270301-000000.crt" {
					t.Error("specific lookup did not select expected write")
				}
			} else {
				if calls != 3 || f.certkeys[name]["cert"] != "old.crt" {
					t.Error("ambiguous lookup advanced to a pair write")
				}
				assertPairSafe(t, err)
				if !strings.Contains(err.Error(), "server-pair change was not attempted") {
					t.Error("missing no-pair-change boundary")
				}
			}
			if f.files[name+"-20270301-000000.crt"] != string(leaf) || f.files[name+"-20270301-000000.key"] != string(key) {
				t.Error("staged files not retained")
			}
		})
	}
}
