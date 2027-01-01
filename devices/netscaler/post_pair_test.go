package netscaler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// Use the repository's synthetic NITRO fixture, not a recorded response.
// Each injected failure follows an actual successful server pair update.
// https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/api-reference/configuration/sslcertkey.html
func TestPostPairInstallOutcomes(t *testing.T) {
	const name = "fixture-private-pair"
	const detail = "fixture-private-response"
	leaf, key := testcert.SelfSigned("server.example.test")
	ca, _ := testcert.SelfSigned("issuer.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key, ChainPEM: ca}
	ic := icName(ca)
	const prefix = "/nitro/v1/config"
	sequence := []string{
		"POST /systemfile", "POST /systemfile", "GET /sslcertkey/" + name,
		"POST /sslcertkey?action=update",
		"GET /sslcertkey/" + ic, "POST /systemfile", "POST /sslcertkey",
		"GET /sslcertkey/" + name, "POST /sslcertkey?action=unlink",
		"POST /sslcertkey?action=link", "POST /nsconfig?action=save",
	}
	for _, tc := range []struct {
		name            string
		index, status   int
		body, fault     string
		cancel, success bool
	}{
		{name: "bare missing lookup", index: 4, status: 404},
		{name: "wrong missing code", index: 4, status: 404, body: `{"errorcode":269}`},
		{name: "duplicate missing code", index: 4, status: 599, body: `{"errorcode":269,"ERRORCODE":258}`},
		{name: "intermediate lookup refusal", index: 4, status: 403, body: `{"errorcode":269,"message":"fixture-private-response"}`},
		{name: "intermediate upload refusal", index: 5, status: 403, body: detail},
		{name: "intermediate add refusal", index: 6, status: 403, body: detail},
		{name: "link source lookup refusal", index: 7, status: 403, body: detail},
		{name: "unlink refusal", index: 8, status: 403, body: detail},
		{name: "link refusal", index: 9, status: 403, body: detail},
		{name: "save refusal", index: 10, status: 403, body: detail},
		{name: "lookup redirect", index: 4, status: 307},
		{name: "upload redirect", index: 5, status: 307},
		{name: "add redirect", index: 6, status: 303},
		{name: "unlink redirect", index: 8, status: 307},
		{name: "link redirect", index: 9, status: 307},
		{name: "save redirect", index: 10, status: 303},
		{name: "lookup embedded error", index: 4, status: 200, body: `{"errorcode":269,"message":"fixture-private-response"}`},
		{name: "add embedded error", index: 6, status: 201, body: `{"errorcode":269,"message":"fixture-private-response"}`},
		{name: "link conflicting status", index: 9, status: 200, body: `{"errorcode":0,"severity":"ERROR"}`},
		{name: "save duplicate code", index: 10, status: 200, body: `{"errorcode":269,"ERRORCODE":0}`},
		{name: "save empty object", index: 10, status: 200, body: `{}`},
		{name: "save message only", index: 10, status: 200, body: `{"message":"fixture-private-refusal"}`},
		{name: "save unknown severity", index: 10, status: 200, body: `{"errorcode":0,"severity":"fixture-private-severity"}`},
		{name: "save nested mixed error", index: 10, status: 200, body: `{"errorcode":0,"batchapi":[{"errorcode":269}]}`},
		{name: "save unknown field", index: 10, status: 200, body: `{"errorcode":0,"error":true}`},
		{name: "save null code", index: 10, status: 200, body: `{"errorcode":null}`},
		{name: "save fractional code", index: 10, status: 200, body: `{"errorcode":0.0}`},
		{name: "save whitespace body", index: 10, status: 200, body: " "},
		{name: "save multistatus", index: 10, status: 207, body: `{"errorcode":0,"batchapi":[{"errorcode":269}]}`},
		{name: "lookup no resource", index: 4, status: 200, body: `{"errorcode":0}`},
		{name: "lookup wrong resource", index: 4, status: 200, body: `{"sslcertkey":[{"certkey":"other","cert":"old.crt"}]}`},
		{name: "lookup nested record error", index: 4, status: 200, body: fmt.Sprintf(`{"sslcertkey":[{"certkey":%q,"cert":"one.crt","errorcode":269}]}`, ic)},
		{name: "lookup null link", index: 4, status: 200, body: fmt.Sprintf(`{"sslcertkey":[{"certkey":%q,"cert":"one.crt","linkcertkeyname":null}]}`, ic)},
		{name: "lookup duplicate resource", index: 4, status: 200, body: fmt.Sprintf(`{"sslcertkey":[{"certkey":%q,"cert":"one.crt"},{"certkey":%q,"cert":"two.crt"}]}`, ic, ic)},
		{name: "lookup duplicated envelope", index: 4, status: 200, body: fmt.Sprintf(`{"sslcertkey":[],"SSLCERTKEY":[{"certkey":%q,"cert":"one.crt"}]}`, ic)},
		{name: "lookup missing contradicts resource", index: 4, status: 599, body: fmt.Sprintf(`{"errorcode":1540,"sslcertkey":[{"certkey":%q,"cert":"one.crt"}]}`, ic)},
		{name: "add async acceptance", index: 6, status: 202},
		{name: "save async acceptance", index: 10, status: 202},
		{name: "save malformed receipt", index: 10, status: 200, body: "fixture-private-response"},
		{name: "save incomplete receipt", index: 10, status: 200, fault: "truncated"},
		{name: "save mismatched framing", index: 10, status: 200, fault: "short"},
		{name: "save oversize", index: 10, status: 200, fault: "oversize"},
		{name: "link interrupted", index: 9, fault: "transport"},
		{name: "save caller canceled", index: 10, status: 503, cancel: true},
		{name: "pre-dispatch cancel after pair", index: 4, fault: "pre-cancel", cancel: true},
		{name: "correct full chain and save", success: true, index: -1},
		{name: "structured success and resource-only lookup", success: true, index: -1, fault: "structured success"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			srv, f := fake(t, map[string]map[string]string{name: {"cert": "old.crt", "key": "old.key", "linkcertkeyname": "old-issuer"}})
			f.files["old.crt"] = "old certificate"
			f.files["old.key"] = "old key"
			var trace []string
			client := &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("X-NITRO-USER") != "nsroot" || r.Header.Get("X-NITRO-PASS") != "pw" {
					t.Fatal("auth changed")
				}
				step := r.Method + " " + strings.TrimPrefix(r.URL.RequestURI(), prefix)
				trace = append(trace, step)
				i := len(trace) - 1
				if i >= 4 && r.Method == http.MethodPost && r.GetBody != nil {
					t.Error("post-pair write replayable")
				}
				if i == tc.index && tc.fault != "pre-cancel" {
					if r.Body != nil {
						_ = r.Body.Close()
					}
					if tc.cancel {
						cancel()
					}
					if tc.fault == "transport" {
						return nil, fmt.Errorf("%s: %w", detail, io.ErrUnexpectedEOF)
					}
					body := tc.body
					if tc.fault == "oversize" {
						body = strings.Repeat("x", maxPairReply+1)
					}
					resp := pairReply(r, tc.status, body)
					if tc.status >= 300 && tc.status < 400 {
						resp.Header.Set("Location", prefix+"/replay")
					}
					switch tc.fault {
					case "truncated":
						resp.Body = pairFaultBody{fmt.Errorf("%s: %w", detail, io.ErrUnexpectedEOF)}
					case "short":
						resp.ContentLength = 1
					}
					return resp, nil
				}
				w := httptest.NewRecorder()
				srv.Config.Handler.ServeHTTP(w, r)
				if i == 3 && tc.fault == "pre-cancel" {
					cancel()
				}
				resp := w.Result()
				resp.Request = r
				if tc.fault == "structured success" {
					if i == 7 {
						ck := f.certkeys[name]
						return pairReply(r, 200, fmt.Sprintf(`{"sslcertkey":[{"certkey":%q,"cert":%q,"key":%q,"linkcertkeyname":%q}]}`, name, ck["cert"], ck["key"], ck["linkcertkeyname"])), nil
					}
					if i >= 3 && r.Method == http.MethodPost && (resp.StatusCode == 200 || resp.StatusCode == 201) {
						_ = resp.Body.Close()
						return pairReply(r, resp.StatusCode, `{"errorcode":0,"severity":"NONE","message":"synthetic success"}`), nil
					}
				}
				return resp, nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "nsroot", Password: "pw", CertKey: name, Save: true, now: at, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, cert)
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) == tc.success || errors.Is(err, context.Canceled) != tc.cancel {
				t.Errorf("unexpected outcome: %v", err)
			}
			assertPairSafe(t, err)
			var refusal interface{ DeviceRefused() }
			if errors.As(err, &refusal) {
				t.Error("partial install was reported as a definite refusal")
			}
			if err != nil && !strings.Contains(err.Error(), "current and staged files stay") {
				t.Error("missing recovery guidance")
			}
			if tc.status != 0 {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
					t.Error("missing safe HTTP status")
				}
			}
			if tc.fault == "transport" || tc.fault == "truncated" {
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Error("missing transport cause")
				}
			}
			if !tc.success {
				end := tc.index + 1
				if tc.fault == "pre-cancel" {
					end = tc.index
				}
				if !reflect.DeepEqual(trace, sequence[:end]) {
					t.Errorf("unexpected cleanup or replay: %v", trace)
				}
			} else {
				want := append(append([]string{}, sequence...), "GET /systemfile?args=filelocation:%2Fnsconfig%2Fssl", "GET /sslcertkey")
				if !reflect.DeepEqual(trace, want) {
					t.Errorf("unexpected success trace: %v", trace)
				}
			}
			if f.certkeys[name]["cert"] != name+"-20270301-000000.crt" || f.files[name+"-20270301-000000.crt"] != string(leaf) || f.files[name+"-20270301-000000.key"] != string(key) {
				t.Error("new primary pair or files not retained")
			}
			if (tc.success || tc.index > 5) && f.files[ic+"-20270301-000000.crt"] != string(ca) {
				t.Error("staged intermediate was removed")
			}
			if f.files["old.crt"] != "old certificate" || f.files["old.key"] != "old key" {
				t.Error("old files were removed")
			}
			if tc.success && f.certkeys[name]["linkcertkeyname"] != ic {
				t.Error("chain not linked")
			}
		})
	}
}

func TestContradictoryPrimaryReceiptKeepsFiles(t *testing.T) {
	for _, existing := range []bool{false, true} {
		for _, tc := range []struct {
			status         int
			receipt, fault string
		}{
			{receipt: `{"errorcode":269,"message":"fixture-private-response"}`},
			{receipt: `{"errorcode":269,"ERRORCODE":0}`},
			{receipt: `{"errorcode":0,"severity":"ERROR"}`},
			{receipt: `{}`},
			{receipt: `{"message":"fixture-private-refusal"}`},
			{receipt: `{"errorcode":0,"severity":"fixture-private-severity"}`},
			{receipt: `{"errorcode":0,"batchapi":[{"errorcode":269}]}`},
			{receipt: `{"errorcode":0,"error":true}`},
			{receipt: `{"errorcode":null}`},
			{receipt: "fixture-private-invalid"},
			{receipt: `[{"errorcode":0}]`},
			{receipt: " "},
			{status: 202},
			{status: 207, receipt: `{"errorcode":0,"batchapi":[{"errorcode":269}]}`},
			{status: 209},
			{status: 204},
			{fault: "wrong status"},
			{fault: "truncated"},
			{fault: "short"},
			{fault: "oversize"},
		} {
			var pairs map[string]map[string]string
			if existing {
				pairs = map[string]map[string]string{"web": {"cert": "old.crt", "key": "old.key"}}
			}
			srv, f := fake(t, pairs)
			var trace []string
			client := &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
				trace = append(trace, r.Method+" "+r.URL.RequestURI())
				w := httptest.NewRecorder()
				srv.Config.Handler.ServeHTTP(w, r)
				if r.Method == http.MethodPost && r.URL.Path == "/nitro/v1/config/sslcertkey" {
					code := 200
					if !existing {
						code = 201
					}
					if tc.status != 0 {
						code = tc.status
					}
					if tc.fault == "wrong status" {
						if existing {
							code = 201
						} else {
							code = 200
						}
					}
					body := tc.receipt
					if tc.fault == "oversize" {
						body = strings.Repeat("x", maxPairReply+1)
					}
					reply := pairReply(r, code, body)
					if tc.fault == "short" {
						reply.ContentLength = 1
					}
					if tc.fault == "truncated" {
						reply.Body = pairFaultBody{fmt.Errorf("fixture-private-reader: %w", io.ErrUnexpectedEOF)}
					}
					return reply, nil
				}
				resp := w.Result()
				resp.Request = r
				return resp, nil
			})}
			leaf, key := testcert.SelfSigned("server.example.test")
			d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "nsroot", Password: "pw", CertKey: "web", Save: true, now: at, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || len(trace) != 4 || f.files[newCert] != string(leaf) || f.files[newKey] != string(key) {
				t.Error("contradictory receipt triggered success or cleanup")
			}
			assertPairSafe(t, err)
		}
	}
}
