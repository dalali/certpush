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
		{name: "redirect", status: 307},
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
		{name: "explicit TLS trust", kind: "trust"},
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
							return reply(400, `{"error":{"message":"private fixture"}}`), nil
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
						res := reply(tc.status, `{"error":{"message":"private fixture"}}`)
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
