package redfish

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/testcert"
)

type fallbackTransport func(*http.Request) (*http.Response, error)

func (f fallbackTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fallbackTruncated struct{}

func (fallbackTruncated) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (fallbackTruncated) Close() error             { return nil }

func syntheticFormatRefusal(value string) []byte {
	raw, _ := json.Marshal(map[string]any{"error": map[string]any{"code": "Base.1.8.GeneralError", "message": "fixture format refusal", "@Message.ExtendedInfo": []any{map[string]any{"MessageId": "Base.1.8.ActionParameterValueFormatError", "MessageArgs": []string{value, "CertificateString", "ReplaceCertificate"}, "Severity": "Warning"}}}})
	return raw
}

// Public ImportSigned exercises the existing PEM-only compatibility path;
// synthetic action and manager responses, not appliance recordings.
func TestImportSignedFallbackOutcome(t *testing.T) {
	leaf, chain, _ := testcert.Issued(false, "bmc.example.test")
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: chain}
	for _, tc := range []struct {
		name, kind       string
		status           int
		unknown, success bool
		marker           error
	}{
		{name: "gateway 502", status: 502, unknown: true},
		{name: "gateway 503", status: 503, unknown: true},
		{name: "gateway 504", status: 504, unknown: true},
		{name: "server 500", status: 500, unknown: true},
		{name: "timeout 408", status: 408, unknown: true},
		{name: "refusal 400", status: 400},
		{name: "refusal 403", status: 403},
		{name: "redirect", status: 307, unknown: true},
		{name: "successful fallback", status: 204, success: true},
		{name: "successful body", status: 200, success: true},
		{name: "successful created", status: 201, success: true},
		{name: "async accepted", status: 202, unknown: true},
		{name: "buffered async canceled", status: 202, kind: "buffered", unknown: true, marker: context.Canceled},
		{name: "buffered async deadline", status: 202, kind: "buffered", unknown: true, marker: context.DeadlineExceeded},
		{name: "drop", kind: "drop", unknown: true},
		{name: "truncated", kind: "truncate", unknown: true},
		{name: "oversized", kind: "oversized", unknown: true},
		{name: "cancel in fallback", kind: "cancel", unknown: true, marker: context.Canceled},
		{name: "deadline in fallback", kind: "deadline", unknown: true, marker: context.DeadlineExceeded},
		{name: "cancel before fallback", kind: "before cancel", marker: context.Canceled},
		{name: "deadline before fallback", kind: "before deadline", marker: context.DeadlineExceeded},
		{name: "custom transport TLS trust", kind: "trust", unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				if tc.marker == context.DeadlineExceeded {
					cancel()
					ctx, cancel = context.WithTimeout(t.Context(), time.Second)
				}
				defer cancel()
				stop := func() {
					if tc.marker == context.DeadlineExceeded {
						<-ctx.Done()
					} else {
						cancel()
					}
				}
				calls := []string{}
				writes := 0
				client := &http.Client{Transport: fallbackTransport(func(r *http.Request) (*http.Response, error) {
					calls = append(calls, r.Method+" "+r.URL.Path)
					if r.Body != nil {
						defer r.Body.Close()
					}
					u, p, ok := r.BasicAuth()
					if !ok || u != "fixture-user" || p != "fixture-secret" {
						t.Error("authentication changed")
					}
					reply := func(status int, body string) *http.Response {
						return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
					}
					switch r.Method + " " + r.URL.Path {
					case "GET /redfish/v1/CertificateService":
						return reply(200, `{}`), nil
					case "POST " + replaceTarget:
						writes++
						var in struct{ CertificateString, CertificateType string }
						if json.NewDecoder(r.Body).Decode(&in) != nil || in.CertificateType != "PEM" {
							t.Error("invalid certificate request")
						}
						if writes == 1 {
							if in.CertificateString != string(cert.FullChain()) {
								t.Error("initial chain changed")
							}
							if strings.HasPrefix(tc.kind, "before ") {
								stop()
							}
							return reply(400, string(syntheticFormatRefusal(in.CertificateString))), nil
						}
						if writes != 2 || in.CertificateString != string(leaf) {
							t.Error("unexpected replacement count or payload")
						}
						if r.GetBody != nil {
							t.Error("fallback body can be replayed")
						}
						switch tc.kind {
						case "drop":
							return nil, fmt.Errorf("private fixture: %w", io.EOF)
						case "truncate":
							res := reply(200, "")
							res.Body = fallbackTruncated{}
							return res, nil
						case "oversized":
							return reply(200, strings.Repeat(" ", (4<<20)+1)), nil
						case "cancel", "deadline":
							stop()
							return nil, fmt.Errorf("private fixture: %w", ctx.Err())
						case "buffered":
							stop()
						case "trust":
							return nil, &tls.CertificateVerificationError{Err: errors.New("private fixture")}
						}
						body := `{"error":{"message":"private fixture"}}`
						if tc.success {
							body = ""
						}
						res := reply(tc.status, body)
						res.Header.Set("Location", "/redirect")
						return res, nil
					case "GET /redfish/v1/Managers":
						return reply(200, `{"Members":[{"@odata.id":"/redfish/v1/Managers/fixture"}]}`), nil
					case "GET /redfish/v1/Managers/fixture":
						return reply(200, `{}`), nil
					case "POST /redfish/v1/Managers/fixture/Actions/Manager.Reset":
						return reply(204, ""), nil
					default:
						t.Error("unexpected request")
						return nil, errors.New("unexpected fixture")
					}
				})}
				d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture-user", Password: "fixture-secret", CertURI: "/redfish/v1/Managers/fixture/Certificates/1", Reset: "always", HTTPClient: client})
				if err != nil {
					t.Fatal(err)
				}
				err = d.ImportSigned(ctx, cert)
				if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
					t.Errorf("incorrect outcome: success=%t unknown=%t", err == nil, errors.Is(err, certpush.ErrOutcomeUnknown))
				}
				if tc.unknown {
					want := "status-field"
					switch tc.kind {
					case "drop", "cancel", "deadline", "trust":
						want = "transport-interrupted"
					case "truncate":
						want = "body-read-failed"
					case "oversized":
						want = "body-too-large"
					}
					var reason interface{ CIReason() string }
					if !errors.As(err, &reason) || reason.CIReason() != want {
						t.Errorf("fallback lost fixed CI reason %s", want)
					}
				}
				if tc.marker != nil && !errors.Is(err, tc.marker) {
					t.Error("lost context marker")
				}
				if err != nil {
					if devmsg.Safe(err) != err.Error() {
						t.Error("persisted diagnostics changed or lost a status")
					}
					if !strings.Contains(err.Error(), "HTTP 400") || strings.Contains(err.Error(), "private fixture") || strings.Contains(err.Error(), "/redfish/") || strings.Contains(err.Error(), "/redirect") {
						t.Error("diagnostic missing initial refusal or includes private detail")
					}
					wantStatus := tc.status
					if strings.HasPrefix(tc.kind, "before ") {
						wantStatus = 400
					}
					var status devmsg.HTTPStatuser
					if errors.As(err, &status) != (wantStatus != 0) || (wantStatus != 0 && status.HTTPStatus() != wantStatus) {
						t.Error("incorrect authoritative HTTP status")
					}
					if tc.kind == "trust" {
						var v *tls.CertificateVerificationError
						if !errors.As(err, &v) || len(v.UnverifiedCertificates) != 0 {
							t.Error("trust type lost")
						}
					}
				}
				want := []string{"GET /redfish/v1/CertificateService", "POST " + replaceTarget}
				if !strings.HasPrefix(tc.kind, "before ") {
					want = append(want, "POST "+replaceTarget)
				}
				if tc.success {
					want = append(want, "GET /redfish/v1/Managers", "GET /redfish/v1/Managers/fixture", "POST /redfish/v1/Managers/fixture/Actions/Manager.Reset")
				}
				if strings.Join(calls, "|") != strings.Join(want, "|") {
					t.Errorf("unexpected trace: %v", calls)
				}
			})
		})
	}
}

func TestInitialReplacementRequiresSpecificFormatRefusalBeforeFallback(t *testing.T) {
	leaf, chain, _ := testcert.Issued(false, "bmc.example.test")
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: chain}
	chainText := string(cert.FullChain())
	valid := string(syntheticFormatRefusal(chainText))
	wrongParam := strings.Replace(valid, `"CertificateString"`, `"CertificateUri"`, 1)
	wrongAction := strings.Replace(valid, `"ReplaceCertificate"`, `"GenerateCSR"`, 1)
	wrongValue := string(syntheticFormatRefusal("fixture-other-input"))
	conflict := strings.TrimSuffix(valid, "}") + `,"success":true}`
	malformed := strings.TrimSuffix(valid, "}")
	missingMessage := strings.Replace(valid, `"message":"fixture format refusal",`, "", 1)
	// JSON encoder sorts keys; remove field with its preceding separator if last.
	missingMessage = strings.Replace(missingMessage, `,"message":"fixture format refusal"`, "", 1)
	badMessage := strings.Replace(valid, `"message":"fixture format refusal"`, `"message":null`, 1)
	badOptional := strings.Replace(valid, `"Severity":"Warning"`, `"Severity":"Warning","RelatedProperties":{}`, 1)
	badNullProperty := strings.Replace(valid, `"Severity":"Warning"`, `"Severity":"Warning","RelatedProperties":[null]`, 1)
	createdAck := `{"error":{"code":"Base.1.8.Created","message":"fixture","@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Created","Severity":"OK"}]}}`
	successAck := `{"error":{"code":"Base.1.8.Success","message":"fixture","@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Success","Severity":"OK"}]}}`
	for _, tc := range []struct {
		name                    string
		status                  int
		body                    string
		unknown, success, retry bool
	}{
		{"declared empty 400", 400, "", true, false, false},
		{"bare 400", 400, "", false, false, false},
		{"generic 400", 400, `{"error":{"code":"Base.1.8.GeneralError","message":"fixture"}}`, false, false, false},
		{"wrong param", 400, wrongParam, false, false, false},
		{"wrong action", 400, wrongAction, false, false, false},
		{"wrong value", 400, wrongValue, false, false, false},
		{"missing message", 400, missingMessage, false, false, false},
		{"null message", 400, badMessage, false, false, false},
		{"malformed optional related properties", 400, badOptional, false, false, false},
		{"null related property element", 400, badNullProperty, false, false, false},
		{"format error + success marker", 400, conflict, true, false, false},
		{"truncated JSON refusal", 400, malformed, true, false, false},
		{"gateway", 502, valid, true, false, false},
		{"throttled", 429, valid, true, false, false},
		{"accepted async", 202, "{}", true, false, false},
		{"redirect", 307, "", true, false, false},
		{"200 contradictory error", 200, valid, true, false, false},
		{"200 success", 200, successAck, false, true, false},
		{"200 success with empty args", 200, strings.Replace(successAck, `"Severity":"OK"`, `"Severity":"OK","MessageArgs":[]`, 1), false, true, false},
		{"200 success missing message", 200, strings.Replace(successAck, `"message":"fixture",`, "", 1), true, false, false},
		{"200 success null message", 200, strings.Replace(successAck, `"message":"fixture"`, `"message":null`, 1), true, false, false},
		{"200 success nonstring message", 200, strings.Replace(successAck, `"message":"fixture"`, `"message":{}`, 1), true, false, false},
		{"200 success empty message", 200, strings.Replace(successAck, `"message":"fixture"`, `"message":" "`, 1), true, false, false},
		{"200 success null args", 200, strings.Replace(successAck, `"Severity":"OK"`, `"Severity":"OK","MessageArgs":null`, 1), true, false, false},
		{"200 success nonarray args", 200, strings.Replace(successAck, `"Severity":"OK"`, `"Severity":"OK","MessageArgs":{}`, 1), true, false, false},
		{"200 success nonstring args", 200, strings.Replace(successAck, `"Severity":"OK"`, `"Severity":"OK","MessageArgs":[1]`, 1), true, false, false},
		{"200 success null arg", 200, strings.Replace(successAck, `"Severity":"OK"`, `"Severity":"OK","MessageArgs":[null]`, 1), true, false, false},
		{"201 created receipt", 201, createdAck, false, true, false},
		{"200 contradictory created receipt", 200, createdAck, true, false, false},
		{"strict format refusal permits one corrected write", 400, valid, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes, resets := 0, 0
			client := &http.Client{Transport: fallbackTransport(func(r *http.Request) (*http.Response, error) {
				reply := func(status int, body string) *http.Response {
					return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
				}
				switch r.Method + " " + r.URL.Path {
				case "GET /redfish/v1/CertificateService":
					return reply(200, `{}`), nil
				case "POST " + replaceTarget:
					writes++
					if r.GetBody != nil {
						t.Fatal("mutating body can be replayed")
					}
					var in struct{ CertificateString string }
					if json.NewDecoder(r.Body).Decode(&in) != nil {
						t.Fatal("invalid fixture payload")
					}
					if writes == 1 {
						if in.CertificateString != chainText {
							t.Fatal("wrong initial payload")
						}
						res := reply(tc.status, tc.body)
						if tc.name == "bare 400" {
							res.Header.Del("Content-Type")
						}
						if tc.status == 307 {
							res.Header.Set("Location", r.URL.Path)
						}
						return res, nil
					}
					if !tc.retry || in.CertificateString != string(leaf) {
						t.Fatal("unsafe second write")
					}
					return reply(204, ""), nil
				case "GET /redfish/v1/Managers":
					return reply(200, `{"Members":[{"@odata.id":"/redfish/v1/Managers/fixture"}]}`), nil
				case "GET /redfish/v1/Managers/fixture":
					return reply(200, `{}`), nil
				case "POST /redfish/v1/Managers/fixture/Actions/Manager.Reset":
					resets++
					return reply(204, ""), nil
				default:
					t.Fatal("unexpected request")
					return nil, nil
				}
			})}
			d, e := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture", Password: "fixture", CertURI: "/redfish/v1/Managers/fixture/Certificates/1", Reset: "always", HTTPClient: client})
			if e != nil {
				t.Fatal(e)
			}
			e = d.ImportSigned(t.Context(), cert)
			count := 1
			if tc.retry {
				count = 2
			}
			if (e == nil) != tc.success || errors.Is(e, certpush.ErrOutcomeUnknown) != tc.unknown || writes != count || (!tc.success && resets != 0) {
				t.Fatalf("wrong outcome %v, writes=%d resets=%d", e, writes, resets)
			}
			if e != nil && (strings.Contains(e.Error(), "-----BEGIN") || strings.Contains(e.Error(), "fixture-other-input")) {
				t.Fatal("device material retained in error")
			}
		})
	}
}

// Leaf-only is an explicit initial format selection, even when the service
// advertises PEMchain. No response authorizes repeating that leaf write.
func TestExplicitLeafOnlyReceiptDiagnostics(t *testing.T) {
	leaf, chain, _ := testcert.Issued(false, "bmc.example.test")
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: chain}
	const secret = "fixture-private-response"
	for _, tc := range []struct {
		name             string
		status           int
		raw              string
		label            string
		unknown, success bool
	}{
		{"success", 204, "", "", false, true},
		{"refusal", 400, string(syntheticFormatRefusal(string(leaf))), "", false, false},
		{"unknown status", 202, "", "status-field", true, false},
		{"length mismatch", 200, "{}", "body-length-mismatch", true, false},
		{"204 body", 204, "{}", "outer-shape", true, false},
		{"contradictory refusal", 400, `{"error":{"code":"Base.1.8.Success","message":"fixture"}}`, "contradictory-refusal", true, false},
		{"malformed", 200, "{", "invalid-json", true, false},
		{"outer shape", 200, "[\"" + secret + "\"]", "outer-shape", true, false},
		{"top-level success info", 200, `{"@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Success","FixtureOptional":true}]}`, "", false, true},
		{"top-level refusal info", 200, `{"@Message.ExtendedInfo":[{"MessageId":"Base.1.8.GeneralError"}]}`, "action-top-level-info", true, false},
		{"unsupported 203", 203, `{}`, "status-field", true, false},
		{"unsupported 206", 206, `{}`, "status-field", true, false},
		{"unknown object", 200, `{"fixtureOptional":true}`, "", false, true},
		{"success extension", 200, `{"error":{"code":"Base.1.8.Success","message":"fixture","FixtureOptional":true,"@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Success","FixtureOptional":true}]},"fixtureOptional":true}`, "", false, true},
		{"case variant failing error", 200, `{"Error":{"code":"Base.1.8.GeneralError","message":"fixture"},"fixtureOptional":true}`, "action-code", true, false},
		{"explicit negative with positive envelope", 200, `{"error":{"code":"Base.1.8.Success","message":"fixture"},"success":false}`, "contradictory-refusal", true, false},
		{"top-level info negative flag", 200, `{"@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Success","success":false}]}`, "action-top-level-info", true, false},
		{"nested info negative status", 200, `{"error":{"code":"Base.1.8.Success","message":"fixture","@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Success","status_code":403}]}}`, "contradictory-refusal", true, false},
		{"decimal failing status", 200, `{"status_code":403.0}`, "contradictory-refusal", true, false},
		{"exponent failing status", 200, `{"http_status":4e2}`, "contradictory-refusal", true, false},
		{"tiny fractional status", 200, `{"status_code":200.0000000000000000001}`, "contradictory-refusal", true, false},
		{"exponent ambiguous status", 200, `{"http_status":2e10000000000}`, "contradictory-refusal", true, false},
		{"case variant malformed message args", 200, `{"error":{"code":"Base.1.8.Success","message":"fixture","@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Success","messageargs":{}}]}}`, "metadata-invalid", true, false},
		{"case variant positive fields", 200, `{"Error":{"CODE":"Base.1.8.Success","MESSAGE":"fixture","@message.extendedinfo":[{"messageid":"Base.1.8.Success","messageargs":[],"FixtureOptional":true}]}}`, "", false, true},
		{"exact decimal and exponent success", 200, `{"status_code":200.0,"http_status":2.01e2,"Status":{"Health":"Warning"},"fixtureOptional":true}`, "", false, true},
		{"top-level positive extended info", 200, `{"@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Success","status_code":2e2,"Success":true,"FixtureOptional":true}]}`, "", false, true},
		{"explicit nested negative", 200, `{"error":{"code":"Base.1.8.Success","message":"fixture","status_code":400}}`, "contradictory-refusal", true, false},
		{"unexpected code", 200, `{"error":{"code":"` + secret + `","message":"fixture"}}`, "action-code", true, false},
		{"message id", 200, `{"error":{"code":"Base.1.8.Success","message":"fixture","@Message.ExtendedInfo":[{"MessageId":"` + secret + `"}]}}`, "action-message-id", true, false},
		{"message fields", 200, `{"error":{"code":"Base.1.8.Success","message":"fixture","@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Success","MessageArgs":{}}]}}`, "metadata-invalid", true, false},
		{"severity", 200, `{"error":{"code":"Base.1.8.Success","message":"fixture","@Message.ExtendedInfo":[{"MessageId":"Base.1.8.Success","Severity":"` + secret + `"}]}}`, "action-severity", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			client := &http.Client{Transport: fallbackTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == "GET" && r.URL.Path == "/redfish/v1/CertificateService" {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
				}
				if r.Method != "POST" || r.URL.Path != replaceTarget {
					t.Fatal("unexpected request")
				}
				writes++
				var in struct{ CertificateString, CertificateType string }
				if json.NewDecoder(r.Body).Decode(&in) != nil || in.CertificateString != string(leaf) || in.CertificateType != "PEM" || r.GetBody != nil {
					t.Fatal("not a single leaf PEM dispatch")
				}
				length := int64(len(tc.raw))
				if tc.name == "length mismatch" {
					length++
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.raw)), ContentLength: length}, nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", CertURI: "/redfish/v1/Managers/fixture/Certificates/1", HTTPClient: client, LeafOnly: true, Reset: "never"})
			if err != nil {
				t.Fatal(err)
			}
			err = d.ImportSigned(t.Context(), cert)
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || writes != 1 {
				t.Fatalf("incorrect outcome %v writes %d", err, writes)
			}
			var reason interface{ CIReason() string }
			if errors.As(err, &reason) != (tc.label != "") || (tc.label != "" && reason.CIReason() != tc.label) {
				t.Fatalf("incorrect CI reason")
			}
			if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(devmsg.Safe(err), secret) || strings.Contains(err.Error(), "-----BEGIN")) {
				t.Fatal("unsafe diagnostic")
			}
		})
	}
	if actionReceiptReason(255).CIReason() != "" {
		t.Fatal("arbitrary reason allowed")
	}
}
