package xcpng

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

const installPrivate = "fixture-private-install"
const ackNull = `{"jsonrpc":"2.0","id":1,"result":null}`
const ackVoid = `{"jsonrpc":"2.0","id":1,"result":""}`
const explicitNotYet = `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"SERVER_CERTIFICATE_NOT_VALID_YET","data":[]}}`

func installFixtureReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

type installBrokenBody struct{}

func (installBrokenBody) Read([]byte) (int, error) {
	return 0, fmt.Errorf("%s: %w", installPrivate, io.ErrUnexpectedEOF)
}
func (installBrokenBody) Close() error { return nil }

func assertInstallPrivate(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var raw *url.Error
	if errors.As(err, &raw) || strings.Contains(err.Error(), installPrivate) ||
		strings.Contains(devmsg.Safe(err), installPrivate) || strings.Contains(err.Error(), fakeSession) ||
		strings.Contains(err.Error(), "BEGIN PRIVATE KEY") {
		t.Fatal("install result exposes request or reply material")
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		assertInstallPrivate(t, e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, cause := range e.Unwrap() {
			assertInstallPrivate(t, cause)
		}
	}
}

// All fixtures are synthetic. The method and JSON-RPC success/error fields
// are documented at:
// https://xapi-project.github.io/new-docs/xen-api/classes/host/index.html
// https://xapi-project.github.io/new-docs/xen-api/wire-protocol/index.html
// https://www.jsonrpc.org/specification
func TestInstallMutationOutcome(t *testing.T) {
	fastNotValidYetWait(t)
	leaf, key := freshCert(t)
	newPair, err := tls.X509KeyPair(leaf, key)
	if err != nil {
		t.Fatal(err)
	}
	old, oldKey := testcert.SelfSignedRSA("host.example.test")
	oldPair, err := tls.X509KeyPair(old, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body, fault, deadline                                         string
		status                                                              int
		cause                                                               error
		unknown, success, probe, offerNew, cancelAfter, cancelProbe, before bool
		retry, refused                                                      bool
	}{
		{name: "null success", body: ackNull, success: true},
		{name: "documented void success", body: ackVoid, success: true},
		{name: "null error compatibility", body: `{"jsonrpc":"2.0","id":1,"result":null,"error":null}`, success: true},
		{name: "explicit rejection", refused: true, body: `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"SERVER_CERTIFICATE_INVALID","data":["` + installPrivate + `"]}}`},
		{name: "unknown error name", refused: true, body: `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"` + installPrivate + `","data":[]}}`},
		{name: "not yet explicit retry", body: explicitNotYet, retry: true, success: true},
		{name: "not yet refusal buffered", body: explicitNotYet, refused: true, cancelAfter: true},
		{name: "not yet retry loses reply", body: explicitNotYet, retry: true, unknown: true, fault: "retry drop", cause: io.EOF},
		{name: "not yet no data no retry", refused: true, body: `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"SERVER_CERTIFICATE_NOT_VALID_YET"}}`},
		{name: "HTTP 403 unreadable body", status: 403, fault: "body"},
		{name: "HTTP 307 no replay", status: 307, fault: "redirect"},
		{name: "HTTP 308 no replay", status: 308, fault: "redirect"},
		{name: "HTTP 408 buffered", status: 408, unknown: true, cancelAfter: true},
		{name: "HTTP 500 buffered", status: 500, unknown: true, cancelAfter: true},
		{name: "HTTP 502 buffered", status: 502, unknown: true, cancelAfter: true},
		{name: "HTTP 503 buffered", status: 503, unknown: true, cancelAfter: true},
		{name: "HTTP 504 buffered", status: 504, unknown: true, cancelAfter: true},
		{name: "HTTP 502 exact target", status: 502, success: true, probe: true, offerNew: true},
		{name: "exact target parent deadline before settle", status: 502, unknown: true, probe: true, offerNew: true, deadline: "parent", cause: context.DeadlineExceeded},
		{name: "exact target internal deadline before settle", status: 502, unknown: true, probe: true, offerNew: true, deadline: "internal", cause: context.DeadlineExceeded},
		{name: "HTTP 500 canceled readback", status: 500, unknown: true, probe: true, cancelProbe: true},
		{name: "HTTP 503 failed readback", status: 503, unknown: true, probe: true, cancelProbe: true, fault: "failed probe"},
		{name: "malformed", body: installPrivate, unknown: true, cancelAfter: true},
		{name: "malformed live caller", body: installPrivate, unknown: true, probe: true, cancelProbe: true},
		{name: "ambiguous duplicate live caller", body: `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"SERVER_CERTIFICATE_NOT_VALID_YET","message":"INTERNAL_ERROR","data":[]}}`, unknown: true, probe: true, cancelProbe: true},
		{name: "missing result", body: `{"jsonrpc":"2.0","id":1}`, unknown: true, cancelAfter: true},
		{name: "wrong result", body: `{"jsonrpc":"2.0","id":1,"result":false}`, unknown: true, cancelAfter: true},
		{name: "wrong version", body: `{"jsonrpc":"1.0","id":1,"result":null}`, unknown: true, cancelAfter: true},
		{name: "wrong id", body: `{"jsonrpc":"2.0","id":2,"result":null}`, unknown: true, cancelAfter: true},
		{name: "duplicate result", body: `{"jsonrpc":"2.0","id":1,"result":false,"result":null}`, unknown: true, cancelAfter: true},
		{name: "duplicate id", body: `{"jsonrpc":"2.0","id":2,"id":1,"result":null}`, unknown: true, cancelAfter: true},
		{name: "duplicate case alias", body: `{"jsonrpc":"2.0","id":2,"ID":1,"result":null}`, unknown: true, cancelAfter: true},
		{name: "conflicting not yet", body: `{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":1,"message":"SERVER_CERTIFICATE_NOT_VALID_YET","data":[]}}`, unknown: true, cancelAfter: true},
		{name: "duplicate error name", body: `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"INTERNAL_ERROR","message":"SERVER_CERTIFICATE_NOT_VALID_YET","data":[]}}`, unknown: true, cancelAfter: true},
		{name: "invalid error type", body: `{"jsonrpc":"2.0","id":1,"error":"` + installPrivate + `"}`, unknown: true, cancelAfter: true},
		{name: "invalid not yet code", body: `{"jsonrpc":"2.0","id":1,"error":{"code":0,"message":"SERVER_CERTIFICATE_NOT_VALID_YET","data":[]}}`, unknown: true, cancelAfter: true},
		{name: "invalid not yet data", body: `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"SERVER_CERTIFICATE_NOT_VALID_YET","data":[null]}}`, unknown: true, cancelAfter: true},
		{name: "oversize", body: ackNull + strings.Repeat(" ", 8<<20), unknown: true, cancelAfter: true},
		{name: "body lost", fault: "body", cause: io.ErrUnexpectedEOF, unknown: true, cancelAfter: true},
		{name: "connection dropped", fault: "drop", cause: io.EOF, unknown: true, cancelAfter: true},
		{name: "operation canceled", fault: "cancel", cause: context.Canceled, unknown: true},
		{name: "opaque pre-send", fault: "opaque", unknown: true, offerNew: true},
		{name: "DNS timeout", fault: "dns", unknown: true, offerNew: true},
		{name: "dial timeout", fault: "dial", cause: os.ErrDeadlineExceeded, unknown: true, offerNew: true},
		{name: "TLS trust", fault: "tls", offerNew: true},
		{name: "direct x509 trust", fault: "x509", offerNew: true},
		{name: "cancel before dispatch", before: true},
		{name: "complete success buffered", body: ackVoid, success: true, cancelAfter: true},
		{name: "complete refusal buffered", refused: true, body: `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"SERVER_CERTIFICATE_INVALID","data":[]}}`, cancelAfter: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var probes atomic.Int32
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("certificate probe sent HTTP request")
			}))
			target.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				probes.Add(1)
				if tc.cancelProbe {
					cancel()
				}
				if tc.fault == "failed probe" {
					return nil, errors.New("synthetic probe failure")
				}
				pair := oldPair
				if tc.offerNew {
					pair = newPair
				}
				return &tls.Config{Certificates: []tls.Certificate{pair}}, nil
			}}
			target.StartTLS()
			defer target.Close()
			var calls []string
			var writes int
			client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
				t.Error("mutation redirect followed")
				return nil
			}, Transport: coverageTransport(func(r *http.Request) (*http.Response, error) {
				if r.Body == nil {
					t.Error("missing request body")
					return nil, errors.New("missing fixture request body")
				}
				defer r.Body.Close()
				var q request
				if json.NewDecoder(r.Body).Decode(&q) != nil {
					t.Error("invalid request")
					return nil, errors.New("invalid fixture request")
				}
				calls = append(calls, q.Method)
				switch q.Method {
				case "session.login_with_password":
					return installFixtureReply(200, `{"jsonrpc":"2.0","id":1,"result":"`+fakeSession+`"}`), nil
				case "host.get_by_uuid":
					if tc.before {
						cancel()
					}
					return installFixtureReply(200, `{"jsonrpc":"2.0","id":1,"result":"`+fakeHost+`"}`), nil
				case "session.logout":
					if r.Context().Err() != nil {
						t.Error("cleanup inherited canceled context")
					}
					return installFixtureReply(200, ackNull), nil
				case installMethod:
					writes++
					if r.GetBody != nil {
						t.Error("mutation exposes replay body")
					}
					if len(q.Params) != 5 || q.Params[0] != fakeSession || q.Params[1] != fakeHost || !strings.Contains(q.Params[3], "BEGIN PRIVATE KEY") {
						t.Error("wrong install arguments")
					}
					if tc.cancelAfter {
						cancel()
					}
					status := tc.status
					if status == 0 {
						status = 200
					}
					if tc.retry && writes == 2 {
						if tc.fault == "retry drop" {
							cancel()
							return nil, fmt.Errorf("%s: %w", installPrivate, io.EOF)
						}
						return installFixtureReply(200, ackVoid), nil
					}
					resp := installFixtureReply(status, tc.body)
					switch tc.fault {
					case "body":
						resp.Body = installBrokenBody{}
					case "drop":
						return nil, fmt.Errorf("%s: %w", installPrivate, io.EOF)
					case "cancel":
						return nil, fmt.Errorf("%s: %w", installPrivate, context.Canceled)
					case "opaque":
						return nil, errors.New(installPrivate)
					case "dns":
						return nil, &net.DNSError{Name: installPrivate, Err: installPrivate, IsTimeout: true}
					case "dial":
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
					case "tls":
						return nil, &tls.CertificateVerificationError{Err: errors.New(installPrivate)}
					case "x509":
						return nil, x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{installPrivate}}, Host: installPrivate}
					case "redirect":
						resp.Header = http.Header{"Location": {"/fixture-replay"}}
					}
					return resp, nil
				default:
					t.Error("unexpected RPC method")
					return nil, errors.New("unexpected RPC method")
				}
			})}
			d, err := New(Config{BaseURL: "https://coordinator.example.test", VerifyAddr: target.Listener.Addr().String(), HostUUID: fakeUUID, Username: "fixture-admin", Password: fakePassword, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			if tc.deadline == "parent" {
				ctx, cancel = context.WithTimeout(t.Context(), 2500*time.Millisecond)
				defer cancel()
			}
			if tc.deadline == "internal" {
				d.confirmTimeout = 2500 * time.Millisecond
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if tc.deadline != "" && probes.Load() < 2 {
				// Verify pauses one second only after a confirmed match,
				// and five seconds otherwise. Two probes within this
				// budget demonstrate the exact leaf was seen before stop.
				t.Error("fixture did not observe the exact leaf before deadline")
			}
			if tc.deadline == "internal" && ctx.Err() != nil {
				t.Error("internal verification deadline canceled caller")
			}
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Error("incorrect install outcome")
			}
			var refusal interface{ DeviceRefused() }
			if errors.As(err, &refusal) != tc.refused {
				t.Error("incorrect definite refusal marker")
			}
			if tc.refused {
				var xe *xapiError
				if !errors.As(err, &xe) || xe.method != installMethod {
					t.Error("lost underlying structured refusal")
				}
			}
			if (probes.Load() > 0) != tc.probe {
				t.Error("unexpected verification probe")
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Error("safe cause lost")
			}
			wantCancel := tc.before || tc.cancelProbe || (tc.cancelAfter && tc.unknown) || tc.fault == "retry drop"
			if (wantCancel || tc.fault == "cancel") != errors.Is(err, context.Canceled) {
				t.Error("incorrect cancellation classification")
			}
			if tc.status >= 300 && !tc.success {
				var st *httpx.StatusError
				if !errors.As(err, &st) || st.Code != tc.status || st.Body != "" {
					t.Error("sanitized status lost")
				}
			}
			if tc.fault == "tls" {
				var trust *tls.CertificateVerificationError
				if !errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0 {
					t.Error("sanitized TLS classification lost")
				}
			}
			if tc.fault == "x509" {
				var trust x509.HostnameError
				if !errors.As(err, &trust) || trust.Host != "" {
					t.Error("sanitized x509 classification lost")
				}
			}
			assertInstallPrivate(t, err)
			want := []string{"session.login_with_password", "host.get_by_uuid"}
			if !tc.before {
				want = append(want, installMethod)
			}
			if tc.retry {
				want = append(want, installMethod)
			}
			want = append(want, "session.logout")
			if !slices.Equal(calls, want) {
				t.Error("unexpected RPC mutation or cleanup sequence")
			}
		})
	}
}

func TestInstallBufferedDeadline(t *testing.T) {
	for _, tc := range []struct {
		name             string
		status           int
		body             string
		unknown, refused bool
	}{
		{"gateway", 502, installPrivate, true, false},
		{"malformed", 200, installPrivate, true, false},
		{"confirmed", 200, ackNull, false, false},
		{"definite refusal", 200, `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"SERVER_CERTIFICATE_INVALID","data":[]}}`, false, true},
		{"not yet explicit refusal", 200, explicitNotYet, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				leaf, key := freshCert(t)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				var calls []string
				client := &http.Client{Transport: coverageTransport(func(r *http.Request) (*http.Response, error) {
					defer r.Body.Close()
					var q request
					if json.NewDecoder(r.Body).Decode(&q) != nil {
						t.Fatal("invalid request")
					}
					calls = append(calls, q.Method)
					switch q.Method {
					case "session.login_with_password":
						return installFixtureReply(200, `{"jsonrpc":"2.0","id":1,"result":"`+fakeSession+`"}`), nil
					case "host.get_by_uuid":
						return installFixtureReply(200, `{"jsonrpc":"2.0","id":1,"result":"`+fakeHost+`"}`), nil
					case "session.logout":
						return installFixtureReply(200, ackNull), nil
					case installMethod:
						<-ctx.Done()
						return installFixtureReply(tc.status, tc.body), nil
					default:
						t.Fatal("unexpected request")
						return nil, errors.New("unexpected request")
					}
				})}
				d, err := New(Config{BaseURL: "https://coordinator.example.test", HostUUID: fakeUUID, Username: "fixture-admin", Password: fakePassword, HTTPClient: client})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
				if (err != nil) != (tc.unknown || tc.refused) || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.DeadlineExceeded) != tc.unknown {
					t.Error("incorrect buffered deadline outcome")
				}
				var refusal interface{ DeviceRefused() }
				if errors.As(err, &refusal) != tc.refused {
					t.Error("incorrect definite refusal marker")
				}
				assertInstallPrivate(t, err)
				if !slices.Equal(calls, []string{"session.login_with_password", "host.get_by_uuid", installMethod, "session.logout"}) {
					t.Error("unexpected RPC sequence")
				}
			})
		})
	}
}
