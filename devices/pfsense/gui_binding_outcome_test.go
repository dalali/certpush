package pfsense

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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

const bindingPrivate = "fixture-private-binding"
const bindingList = "GET /api/v2/system/certificates"
const bindingSave = "POST /api/v2/system/certificate"
const bindingPatch = "PATCH /api/v2/system/webgui/settings"

func bindingFixtureReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

type bindingInterruptedBody struct{}

func (bindingInterruptedBody) Read([]byte) (int, error) {
	return 0, fmt.Errorf("%s: %w", bindingPrivate, io.ErrUnexpectedEOF)
}
func (bindingInterruptedBody) Close() error { return nil }

// The endpoint and the sslcertref field are publicly documented in
// https://pfrest.org/php-docs/classes/RESTAPI-Endpoints-SystemWebGUISettingsEndpoint.html
// https://docs.pfrest.org/ansible-collection-pfsense/collections/pfrest/pfsense/system_webgui_settings_module.html
// All the response bodies, faults and TLS certificates are synthetic.
func TestGUIBindingOutcome(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	old, oldKey := testcert.SelfSigned("fixture.example.test")
	newPair, err := tls.X509KeyPair(leaf, key)
	if err != nil {
		t.Fatal(err)
	}
	oldPair, err := tls.X509KeyPair(old, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body                                     string
		status                                         int
		fault                                          string
		cause                                          error
		unknown, success, probe, offerNew, cancelProbe bool
	}{
		{name: "complete 200", body: `{"code":200}`, success: true},
		{name: "empty 204", status: 204, success: true},
		{name: "complete legacy text", body: bindingPrivate, success: true},
		{name: "HTTP 400", status: 400},
		{name: "HTTP 403 with unreadable body", status: 403, fault: "truncate"},
		{name: "HTTP 302", status: 302, fault: "redirect"},
		{name: "HTTP 307", status: 307, fault: "redirect"},
		{name: "HTTP 308", status: 308, fault: "redirect"},
		{name: "HTTP 500 old leaf", status: 500, unknown: true, probe: true},
		{name: "HTTP 502 old leaf", status: 502, unknown: true, probe: true},
		{name: "HTTP 503 old leaf", status: 503, unknown: true, probe: true},
		{name: "HTTP 504 old leaf", status: 504, unknown: true, probe: true},
		{name: "HTTP 502 exact leaf", status: 502, success: true, probe: true, offerNew: true},
		{name: "HTTP 503 failed probe", status: 503, fault: "failed probe", unknown: true, probe: true},
		{name: "HTTP 502 canceled probe", status: 502, unknown: true, probe: true, cancelProbe: true},
		{name: "drop old leaf", fault: "drop", cause: io.EOF, unknown: true, probe: true},
		{name: "drop exact leaf", fault: "drop", success: true, probe: true, offerNew: true},
		{name: "unreadable body", fault: "truncate", cause: io.ErrUnexpectedEOF, unknown: true, probe: true},
		{name: "oversize", body: strings.Repeat(" ", (8<<20)+1), unknown: true, probe: true},
		{name: "operation canceled", fault: "operation cancel", cause: context.Canceled, unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var probes atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				t.Error("leaf probe sent HTTP request")
				w.WriteHeader(400)
			}))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				probes.Add(1)
				if tc.cancelProbe {
					cancel()
				}
				if tc.fault == "failed probe" {
					return nil, errors.New("fixture TLS failure")
				}
				pair := oldPair
				if tc.offerNew {
					pair = newPair
				}
				return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
			}}
			srv.StartTLS()
			defer srv.Close()
			var calls []string
			client := &http.Client{Transport: bindingTimeoutTransport(func(r *http.Request) (*http.Response, error) {
				call := r.Method + " " + r.URL.Path
				calls = append(calls, call)
				if r.Body != nil {
					defer r.Body.Close()
				}
				switch call {
				case bindingList:
					return bindingFixtureReply(200, `{"data":[]}`), nil
				case bindingSave:
					return bindingFixtureReply(200, `{"data":{"refid":"fixture-ref"}}`), nil
				case bindingPatch:
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil || body["sslcertref"] != "fixture-ref" || r.Header.Get("X-API-Key") != bindingPrivate {
						t.Error("binding request changed")
					}
					status := tc.status
					if status == 0 {
						status = 200
					}
					resp := bindingFixtureReply(status, tc.body)
					switch tc.fault {
					case "redirect":
						resp.Header = http.Header{"Location": {"/fixture-replay?marker=" + bindingPrivate}}
					case "drop":
						return nil, fmt.Errorf("%s: %w", bindingPrivate, io.EOF)
					case "operation cancel":
						return nil, fmt.Errorf("%s: %w", bindingPrivate, context.Canceled)
					case "truncate":
						resp.Body = bindingInterruptedBody{}
					}
					return resp, nil
				default:
					t.Error("unexpected additional request")
					return bindingFixtureReply(200, ""), nil
				}
			})}
			d, err := New(Config{BaseURL: srv.URL, APIKey: bindingPrivate, WebGUI: true, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			d.settle = 150 * time.Millisecond
			if tc.offerNew {
				d.settle = 900 * time.Millisecond
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Error("incorrect binding outcome")
			}
			if (probes.Load() > 0) != tc.probe {
				t.Error("unexpected leaf probe behavior")
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Error("safe cause lost")
			}
			if tc.cancelProbe && !errors.Is(err, context.Canceled) {
				t.Error("readback cancellation lost")
			}
			if tc.status >= 300 && !tc.success {
				var st *httpx.StatusError
				if !errors.As(err, &st) || st.Code != tc.status || st.Body != "" {
					t.Error("sanitized HTTP status lost")
				}
			}
			if tc.unknown && (err == nil || !strings.Contains(err.Error(), "was not confirmed")) {
				t.Error("missing unconfirmed diagnostic")
			}
			assertBindingPrivate(t, err)
			if !slices.Equal(calls, []string{bindingList, bindingSave, bindingPatch}) {
				t.Error("unexpected binding request sequence")
			}
		})
	}
}

// Buffered responses can outlive a canceled caller. Use virtual time for
// deadlines, so the exact dispatch boundary is deterministic without sleeps.
func TestGUIBindingCancellationBoundary(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		before, definite, success bool
		status                    int
		fault                     string
	}{
		{name: "before binding", before: true},
		{name: "before receiving reply", fault: "drop"},
		{name: "buffered gateway error", status: 502},
		{name: "buffered truncation", fault: "truncate"},
		{name: "buffered complete 2xx", success: true},
		{name: "buffered refusal", status: 403, definite: true},
	} {
		for _, deadline := range []bool{false, true} {
			name := tc.name + "/cancel"
			if deadline {
				name = tc.name + "/deadline"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					marker := error(context.Canceled)
					if deadline {
						cancel()
						ctx, cancel = context.WithTimeout(t.Context(), time.Second)
						marker = context.DeadlineExceeded
					}
					defer cancel()
					stop := func() {
						if deadline {
							<-ctx.Done()
						} else {
							cancel()
						}
					}
					var calls []string
					client := &http.Client{Transport: bindingTimeoutTransport(func(r *http.Request) (*http.Response, error) {
						call := r.Method + " " + r.URL.Path
						calls = append(calls, call)
						if r.Body != nil {
							r.Body.Close()
						}
						switch call {
						case bindingList:
							return bindingFixtureReply(200, `{"data":[]}`), nil
						case bindingSave:
							if tc.before {
								stop()
							}
							return bindingFixtureReply(200, `{"data":{"refid":"fixture-ref"}}`), nil
						case bindingPatch:
							if ctx.Err() != nil {
								t.Error("binding already canceled before dispatch")
							}
							stop()
							if tc.fault == "drop" {
								return nil, fmt.Errorf("%s: %w", bindingPrivate, io.EOF)
							}
							status := tc.status
							if status == 0 {
								status = 200
							}
							resp := bindingFixtureReply(status, bindingPrivate)
							if tc.fault == "truncate" {
								resp.Body = bindingInterruptedBody{}
							}
							return resp, nil
						default:
							t.Error("unexpected binding request")
							return nil, errors.New("fixture rejected unexpected request")
						}
					})}
					d, err := New(Config{BaseURL: "https://fixture.example.test", WebGUI: true, HTTPClient: client})
					if err != nil {
						t.Fatal(err)
					}
					err = d.Install(ctx, certificate)
					unknown := !tc.before && !tc.definite && !tc.success
					if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != unknown || errors.Is(err, marker) != (unknown || tc.before) {
						t.Error("incorrect binding cancellation boundary")
					}
					if tc.status != 0 {
						var st *httpx.StatusError
						if !errors.As(err, &st) || st.Code != tc.status || st.Body != "" {
							t.Error("safe status lost")
						}
					}
					if tc.fault == "drop" && !errors.Is(err, io.EOF) {
						t.Error("drop cause lost")
					}
					if tc.fault == "truncate" && !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Error("body cause lost")
					}
					want := []string{bindingList, bindingSave}
					if !tc.before {
						want = append(want, bindingPatch)
					}
					if !slices.Equal(calls, want) {
						t.Error("unexpected binding request sequence")
					}
					assertBindingPrivate(t, err)
				})
			})
		}
	}
}

func assertBindingPrivate(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var raw *url.Error
	if errors.As(err, &raw) || strings.Contains(err.Error(), bindingPrivate) || strings.Contains(devmsg.Safe(err), bindingPrivate) {
		t.Fatal("binding error exposes request or response material")
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		assertBindingPrivate(t, e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, cause := range e.Unwrap() {
			assertBindingPrivate(t, cause)
		}
	}
}
