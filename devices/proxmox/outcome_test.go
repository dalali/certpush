package proxmox

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

func TestInstallOutcomeReceipts(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, product := range []string{"pve", "pbs"} {
		info := string(syntheticReceipt(product, leaf))
		for _, tc := range []struct {
			name                        string
			status                      int
			body                        string
			truncated, unknown, success bool
		}{
			{"null", 200, `{"data":null}`, false, true, false},
			{"certificate details", 200, info, false, false, true},
			{"empty error collection", 200, strings.TrimSuffix(info, "}") + `,"errors":{}}`, false, false, true},
			{"no receipt", 200, "", false, true, false},
			{"missing data", 200, `{"message":"success"}`, false, true, false},
			{"null root", 200, "null", false, true, false},
			{"truncated", 200, `{"data":null}`, true, true, false},
			{"oversized", 200, `{"data":null}` + strings.Repeat(" ", receiptBodyLimit), false, true, false},
			{"trailing object", 200, `{"data":null}{}`, false, true, false},
			{"duplicated data", 200, `{"data":false,"DATA":null}`, false, true, false},
			{"invalid data type", 200, `{"data":true}`, false, true, false},
			{"error object disguised as data", 200, `{"data":{"error":"fixture-private-response"}}`, false, true, false},
			{"explicit error", 200, `{"data":null,"errors":{"key":"fixture-private-response"}}`, false, true, false},
			{"nested explicit error", 200, `{"data":[{"subject":"fixture","issuer":"fixture-ca","error":"fixture-private-response"}]}`, false, true, false},
			{"negative status", 200, `{"data":null,"status":"error"}`, false, true, false},
			{"negative numeric status", 200, `{"data":null,"status":-1}`, false, true, false},
			{"nonfinal numeric status", 200, `{"data":null,"status":202}`, false, true, false},
			{"redirect numeric status", 200, `{"data":null,"status":307}`, false, true, false},
			{"object status", 200, `{"data":null,"status":{"error":"fixture-private-response"}}`, false, true, false},
			{"unrecognized status", 200, `{"data":null,"status":"unrecognized"}`, false, true, false},
			{"failed http status", 200, `{"data":null,"http_status":500}`, false, true, false},
			{"nested failing status", 200, `{"data":[{"subject":"fixture","issuer":"fixture-ca","http_status":500}]}`, false, true, false},
			{"null status", 200, strings.TrimSuffix(info, "}") + `,"status":null}`, false, false, true},
			{"valid HTTP status", 200, strings.TrimSuffix(info, "}") + `,"http_status":200}`, false, false, true},
			{"refusal with positive status", 403, `{"data":null,"http_status":200}`, false, true, false},
			{"subject only", 200, `{"data":[{"subject":"fixture"}]}`, false, true, false},
			{"unsupported object", 200, `{"data":{"subject":"fixture","issuer":"fixture-ca"}}`, false, true, false},
			{"malformed fingerprint", 200, `{"data":[{"subject":"fixture","issuer":"fixture-ca","fingerprint":"not-a-fingerprint"}]}`, false, true, false},
			{"explicit false", 200, `{"data":null,"success":false}`, false, true, false},
			{"duplicate cert identity", 200, `{"data":[{"subject":"wrong","SUBJECT":"fixture","issuer":"fixture-ca"}]}`, false, true, false},
			{"unexpected status", 202, info, false, true, false},
			{"unexpected no content", 204, "", false, true, false},
			{"server error", 500, "fixture-private-response", false, true, false},
			{"request timeout", 408, `{"data":null}`, false, true, false},
			{"throttled", 429, `{"data":null}`, false, true, false},
			{"gateway", 502, "fixture-private-response", false, true, false},
			{"refused", 400, `{"data":null,"errors":{"key":"fixture-private-response"}}`, false, false, false},
			{"forbidden", 403, `{"data":null}`, false, false, false},
			{"refused contradictory", 403, info, false, true, false},
			{"refused contradictory duplicate", 403, `{"data":[{"subject":"fixture","issuer":"fixture-ca"}],"DATA":null}`, false, true, false},
			{"refused truncated", 403, `{"data":null}`, true, true, false},
			{"refused contradictory malformed", 403, `{"data":[{"subject":"fixture","issuer":"fixture-ca"}],"later":`, false, true, false},
			{"redirect changes method", 302, `{"data":null}`, false, true, false},
			{"redirect", 307, `{"data":null}`, false, true, false},
			{"redirect contradictory", 307, `{"success":true,"data":null}`, false, true, false},
		} {
			t.Run(product+"/"+tc.name, func(t *testing.T) {
				var calls atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if r.Method != http.MethodPost || r.URL.Path != "/api2/json/nodes/fixture/certificates/custom" {
						t.Error("unexpected request")
						w.WriteHeader(400)
						return
					}
					if r.ParseForm() != nil || r.PostForm.Get("restart") != "1" || r.PostForm.Get("force") != "1" {
						t.Error("unexpected upload")
					}
					if tc.truncated {
						w.Header().Set("Content-Length", "200")
					}
					if tc.status == 307 || tc.status == 302 {
						w.Header().Set("Location", r.URL.Path)
					}
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
				}))
				defer srv.Close()
				d, e := New(Config{BaseURL: srv.URL, Node: "fixture", TokenID: "fixture-token", TokenSecret: "fixture-private-secret", Product: product, HTTPClient: srv.Client()})
				if e != nil {
					t.Fatal(e)
				}
				e = d.Install(t.Context(), cert)
				if (e == nil) != tc.success || errors.Is(e, certpush.ErrOutcomeUnknown) != tc.unknown || calls.Load() != 1 {
					t.Fatalf("wrong disposition/call count: %v / %d", e, calls.Load())
				}
				if e != nil {
					if strings.Contains(e.Error(), "fixture-private-response") || strings.Contains(e.Error(), "fixture-private-secret") {
						t.Fatal("device text leaked")
					}
					if tc.status != 200 {
						var status *httpx.StatusError
						if !errors.As(e, &status) || status.Code != tc.status {
							t.Fatalf("lost typed status: %v", e)
						}
					}
				}
			})
		}
	}
}

func TestInstallResponseLostAfterMutation(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, product := range []string{"pve", "pbs"} {
		t.Run(product, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				conn, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				_ = conn.Close()
			}))
			defer srv.Close()
			d, e := New(Config{BaseURL: srv.URL, Node: "fixture", TokenID: "fixture-token", TokenSecret: "fixture-private-secret", Product: product, HTTPClient: srv.Client()})
			if e != nil {
				t.Fatal(e)
			}
			e = d.Install(t.Context(), cert)
			if !errors.Is(e, certpush.ErrOutcomeUnknown) || calls.Load() != 1 {
				t.Fatalf("lost upload not unknown or replayed: %v", e)
			}
		})
	}
}

type outcomeTransport func(*http.Request) (*http.Response, error)

func (f outcomeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInstallCancellationDispatchBoundary(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, before := range []bool{true, false} {
		t.Run(fmt.Sprint(before), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var writes int
			client := &http.Client{Transport: outcomeTransport(func(r *http.Request) (*http.Response, error) {
				writes++
				if r.GetBody != nil {
					t.Error("upload body replayable")
				}
				defer r.Body.Close()
				_, _ = io.Copy(io.Discard, r.Body)
				cancel()
				return nil, fmt.Errorf("fixture-private-secret: %w", context.Canceled)
			})}
			d, e := New(Config{BaseURL: "https://127.0.0.1", Node: "fixture", TokenID: "fixture-token", TokenSecret: "fixture-private-secret", HTTPClient: client})
			if e != nil {
				t.Fatal(e)
			}
			wantWrites := 1
			if before {
				cancel()
				wantWrites = 0
			}
			e = d.Install(ctx, cert)
			if before == false {
				assertSanitizedTree(t, e)
			}
			if !errors.Is(e, context.Canceled) || errors.Is(e, certpush.ErrOutcomeUnknown) == before || writes != wantWrites || strings.Contains(e.Error(), "fixture-private-secret") {
				t.Fatalf("wrong dispatch result: %v / %d", e, writes)
			}
		})
	}
}

func TestInstallTLSFailureBeforeHTTPDispatch(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) }))
	defer srv.Close()
	// The normal transport does not trust the fixture's server certificate.
	d, err := New(Config{BaseURL: srv.URL, Node: "fixture", TokenID: "fixture-token", TokenSecret: "fixture-private-secret"})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || calls.Load() != 0 || strings.Contains(err.Error(), "fixture-private-secret") {
		t.Fatalf("TLS predispatch result: %v", err)
	}
}

func assertSanitizedTree(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), "fixture-private-secret") || strings.Contains(err.Error(), "fixture-private-response") || strings.Contains(err.Error(), "https://127.0.0.1") {
		t.Fatal("raw transport error retained in error tree")
	}
	switch x := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range x.Unwrap() {
			assertSanitizedTree(t, child)
		}
	case interface{ Unwrap() error }:
		assertSanitizedTree(t, x.Unwrap())
	}
}

func TestMalformedDeclaredJSONRefusalIsUnknown(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	for _, media := range []string{"application/json; charset=utf-8", "application/problem+json", "text/plain"} {
		for _, body := range []string{"not JSON", "", "  \n"} {
			t.Run(media+"/"+fmt.Sprint(len(body)), func(t *testing.T) {
				var writes atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					writes.Add(1)
					w.Header().Set("Content-Type", media)
					w.WriteHeader(403)
					_, _ = io.WriteString(w, body)
				}))
				defer srv.Close()
				d, e := New(Config{BaseURL: srv.URL, Node: "fixture", TokenID: "fixture-token", TokenSecret: "fixture-private-secret", HTTPClient: srv.Client()})
				if e != nil {
					t.Fatal(e)
				}
				e = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
				if e == nil || errors.Is(e, certpush.ErrOutcomeUnknown) != (media != "text/plain") || writes.Load() != 1 {
					t.Fatalf("incorrect declared receipt classification: %v", e)
				}
			})
		}
	}
}

func TestActualCertificateReceiptIdentity(t *testing.T) {
	leaf, inter, key := testcert.Issued(false, "fixture.example.test")
	other, _, _ := testcert.Issued(false, "fixture.example.test")
	ids, e := fingerprintChain(append(append([]byte{}, leaf...), inter...))
	if e != nil {
		t.Fatal(e)
	}
	wrong, e := fingerprintChain(other)
	if e != nil {
		t.Fatal(e)
	}
	obj := func(id fingerprint) map[string]any { return map[string]any{"fingerprint": hex.EncodeToString(id[:])} }
	one, two, otherObj := obj(ids[0]), obj(ids[1]), obj(wrong[0])
	spaced := obj(ids[0])
	f := hex.EncodeToString(ids[0][:])
	var pairs []string
	for i := 0; i < len(f); i += 2 {
		pairs = append(pairs, strings.ToUpper(f[i:i+2]))
	}
	spaced["fingerprint"] = strings.Join(pairs, ":")
	conflict := obj(ids[0])
	conflict["pem"] = string(other)
	nested := obj(ids[0])
	nested["unknown"] = map[string]any{"error": "fixture-private-response"}
	for _, tc := range []struct {
		name, product string
		data          any
		ok            bool
	}{
		{"VE exact leaf", "pve", one, true},
		{"VE colon uppercase fingerprint", "pve", spaced, true},
		{"VE wrong same-name certificate", "pve", otherObj, false},
		{"VE array unsupported", "pve", []any{one, two}, false},
		{"PBS exact ordered certificates", "pbs", []any{one, two}, true},
		{"PBS intermediate before leaf", "pbs", []any{two, one}, false},
		{"PBS leaf only", "pbs", []any{one}, true},
		{"PBS intermediate only", "pbs", []any{two}, false},
		{"PBS empty array", "pbs", []any{}, false},
		{"PBS duplicate leaf", "pbs", []any{one, one}, false},
		{"PBS extra fingerprint", "pbs", []any{one, two, otherObj}, false},
		{"PBS wrong intermediate", "pbs", []any{one, otherObj}, false},
		{"PBS object unsupported", "pbs", one, false},
		{"contradictory PEM", "pve", conflict, false},
		{"nested unknown error", "pve", nested, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, e := json.Marshal(map[string]any{"data": tc.data})
			if e != nil {
				t.Fatal(e)
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(raw) }))
			defer srv.Close()
			d, e := New(Config{Product: tc.product, BaseURL: srv.URL, Node: "fixture", TokenID: "fixture", TokenSecret: "fixture", HTTPClient: srv.Client()})
			if e != nil {
				t.Fatal(e)
			}
			e = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key})
			if (e == nil) != tc.ok || errors.Is(e, certpush.ErrOutcomeUnknown) == tc.ok {
				t.Fatalf("incorrect receipt disposition: %v", e)
			}
		})
	}
}

// A custom response allows us to distinguish a declared-length mismatch
// without a read error from a body read that actually fails.
type receiptErrorReader struct{}

func (receiptErrorReader) Read([]byte) (int, error) {
	return 0, errors.New("fixture-private-response")
}

func TestPBSReceiptDiagnostics(t *testing.T) {
	leaf, inter, key := testcert.Issued(false, "fixture.example.test")
	other, _, _ := testcert.Issued(false, "fixture.example.test")
	ids, err := fingerprintChain(append(append([]byte{}, leaf...), inter...))
	if err != nil {
		t.Fatal(err)
	}
	otherIDs, err := fingerprintChain(other)
	if err != nil {
		t.Fatal(err)
	}
	fingerprintJSON := func(id fingerprint) string {
		return fmt.Sprintf(`"fingerprint":"%s"`, hex.EncodeToString(id[:]))
	}
	one, two := fingerprintJSON(ids[0]), fingerprintJSON(ids[1])
	wrong := fingerprintJSON(otherIDs[0])
	object := func(fields string) string { return "{" + fields + "}" }
	receipt := func(items ...string) string {
		return `{"data":[` + strings.Join(items, ",") + `]}`
	}
	withOuter := func(raw, field string) string {
		return strings.TrimSuffix(raw, "}") + "," + field + "}"
	}
	full := receipt(object(one), object(two))
	private := "fixture-private-response"
	for _, tc := range []struct {
		name, raw, label string
		status           int
		length           int64
		readErr, refusal bool
	}{
		{name: "complete", raw: full},
		{name: "intermediate before leaf", raw: receipt(object(two), object(one)), label: "fingerprint-mismatch"},
		{name: "leaf only", raw: receipt(object(one))},
		{name: "intermediate only", raw: receipt(object(two)), label: "fingerprint-mismatch"},
		{name: "metadata permitted", raw: receipt(object(one+`,"issuer":"fixture-private-response","san":[],"pem":null`), object(two))},
		{name: "empty optional error permitted", raw: withOuter(full, `"errors":{}`)},
		{name: "read failed", raw: full, label: "body-read-failed", readErr: true},
		{name: "too large", raw: full + strings.Repeat(" ", receiptBodyLimit), label: "body-too-large"},
		{name: "length mismatch", raw: full, label: "body-length-mismatch", length: int64(len(full) + 1)},
		{name: "outer shape", raw: `["fixture-private-response"]`, label: "outer-shape"},
		{name: "invalid trailing JSON", raw: full + `{"fixture-private-response":true}`, label: "invalid-json"},
		{name: "missing data", raw: `{"unexpected":"fixture-private-response"}`, label: "data-missing"},
		{name: "wrong data shape", raw: `{"data":` + object(one) + `}`, label: "data-shape"},
		{name: "more items than submitted", raw: receipt(object(one), object(two), object(wrong)), label: "data-count"},
		{name: "empty array", raw: receipt(), label: "data-count"},
		{name: "wrong item shape", raw: receipt("null", object(two)), label: "certificate-shape"},
		{name: "missing fingerprint", raw: receipt(`{"subject":"fixture-private-response"}`, object(two)), label: "fingerprint-missing"},
		{name: "malformed fingerprint", raw: receipt(`{"fingerprint":"fixture-private-response"}`, object(two)), label: "fingerprint-invalid"},
		{name: "wrong fingerprint", raw: receipt(object(wrong), object(two)), label: "fingerprint-mismatch"},
		{name: "duplicate fingerprint", raw: receipt(object(one), object(one)), label: "fingerprint-repeated"},
		{name: "invalid PEM", raw: receipt(object(one+`,"pem":"fixture-private-response"`), object(two)), label: "pem-invalid"},
		{name: "wrong PEM", raw: receipt(object(one+`,"pem":`+fmt.Sprintf("%q", string(other))), object(two)), label: "pem-mismatch"},
		{name: "optional metadata", raw: receipt(object(one+`,"notafter":"fixture-private-response"`), object(two)), label: "metadata-invalid"},
		{name: "duplicate field", raw: receipt(object(one+`,"FINGERPRINT":"fixture-private-response"`), object(two)), label: "duplicate-field"},
		{name: "duplicate outer field", raw: withOuter(full, `"DATA":null`), label: "duplicate-field"},
		{name: "nested unknown field", raw: receipt(object(one+`,"fixture-private-response":{"value":"fixture-private-response"}`), object(two)), label: "nested-field"},
		{name: "negative status", raw: withOuter(full, `"status":"fixture-private-response"`), label: "status-field"},
		{name: "negative success", raw: withOuter(full, `"success":false`), label: "success-field"},
		{name: "error field", raw: receipt(object(one+`,"error":"fixture-private-response"`), object(two)), label: "error-field"},
		{name: "explicit refusal", raw: `{"data":null,"error":"fixture-private-response"}`, status: 403, refusal: true},
		{name: "contradictory refusal", raw: full, status: 403, label: "contradictory-refusal"},
		{name: "malformed refusal", raw: "fixture-private-response", status: 403, label: "invalid-json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.status
			if status == 0 {
				status = http.StatusOK
			}
			var calls int
			client := &http.Client{Transport: outcomeTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.GetBody != nil {
					t.Error("upload body replayable")
				}
				defer r.Body.Close()
				_, _ = io.Copy(io.Discard, r.Body)
				var body io.Reader = strings.NewReader(tc.raw)
				if tc.readErr {
					body = io.MultiReader(body, receiptErrorReader{})
				}
				return &http.Response{
					StatusCode:    status,
					Header:        http.Header{"Content-Type": {"application/json"}},
					Body:          io.NopCloser(body),
					ContentLength: tc.length,
				}, nil
			})}
			d, e := New(Config{Product: "pbs", BaseURL: "https://127.0.0.1", Node: "fixture", TokenID: "fixture", TokenSecret: "fixture-private-secret", HTTPClient: client})
			if e != nil {
				t.Fatal(e)
			}
			e = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key})
			if calls != 1 || errors.Is(e, certpush.ErrOutcomeUnknown) != (tc.label != "") || (e == nil) != (tc.label == "" && !tc.refusal) {
				t.Fatalf("wrong disposition/call count: %v / %d", e, calls)
			}
			// The live diagnostic harness can recover only the fixed typed
			// label, even through ordinary wrapping, without rendering the
			// complete error or scraping text. Success/refusal has no label.
			wrapped := e
			if e != nil {
				wrapped = fmt.Errorf("device stage: %w", fmt.Errorf("renewal: %w", e))
			}
			var diagnostic interface{ ProxmoxReceiptReason() string }
			if errors.As(wrapped, &diagnostic) != (tc.label != "") ||
				(diagnostic != nil && diagnostic.ProxmoxReceiptReason() != tc.label) {
				t.Fatal("incorrect typed receipt diagnostic")
			}
			var ciDiagnostic interface{ CIReason() string }
			if errors.As(wrapped, &ciDiagnostic) != (tc.label != "") ||
				(ciDiagnostic != nil && ciDiagnostic.CIReason() != tc.label) {
				t.Fatal("incorrect fixed CI diagnostic")
			}
			if e == nil {
				return
			}
			assertSanitizedTree(t, e)
			for _, text := range []string{e.Error(), devmsg.Safe(e), devmsg.Upload("install", e).Error()} {
				if strings.Contains(text, private) || strings.Contains(text, "fixture-private-secret") ||
					strings.Contains(text, hex.EncodeToString(ids[0][:])) || strings.Contains(text, hex.EncodeToString(otherIDs[0][:])) ||
					strings.Contains(text, "BEGIN CERTIFICATE") {
					t.Fatal("raw receipt data leaked")
				}
				if tc.label != "" && !strings.Contains(text, "(receipt: "+tc.label+")") {
					t.Fatalf("missing fixed receipt label: %q", text)
				}
				if tc.refusal && strings.Contains(text, "receipt:") {
					t.Fatalf("diagnostic changed explicit refusal: %q", text)
				}
			}
			var typedStatus *httpx.StatusError
			if !errors.As(e, &typedStatus) || typedStatus.Code != status {
				t.Fatalf("lost typed status: %v", e)
			}
		})
	}
}

// An unlisted string cannot become a public reason even if its shape looks valid.
func TestReceiptCIReasonRejectsUnlisted(t *testing.T) {
	r := receiptReason("synthetic-private-sentinel")
	if r.CIReason() != "" || r.ProxmoxReceiptReason() != "" || r.Error() != "receipt: unknown" {
		t.Fatal("unlisted receipt diagnostic was exposed")
	}
}
