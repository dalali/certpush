package opnsense

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type saveTransport func(*http.Request) (*http.Response, error)

func (f saveTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type interruptedSaveBody struct{ io.Reader }

func (b interruptedSaveBody) Read(p []byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (b interruptedSaveBody) Close() error               { return nil }

func TestInstallCertificateSaveOutcome(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, update := range []bool{false, true} {
		for _, tc := range []struct {
			name, body                                                              string
			status                                                                  int
			unknown, success, drop, truncate, oversized, cancelBefore, cancelDuring bool
		}{
			{name: "saved", body: `{"result":"saved"}`, status: 200, success: true},
			{name: "refused", body: `{"result":"failed","validations":{"synthetic":"private fixture"}}`, status: 200},
			{name: "400", status: 400},
			{name: "307", status: 307},
			{name: "408", status: 408, unknown: true},
			{name: "500", status: 500, unknown: true},
			{name: "502", status: 502, unknown: true},
			{name: "drop", drop: true, unknown: true},
			{name: "truncated", status: 200, truncate: true, unknown: true},
			{name: "empty", status: 200, unknown: true},
			{name: "malformed", status: 200, body: `{"result":"saved"`, unknown: true},
			{name: "null", status: 200, body: "null", unknown: true},
			{name: "missing result", status: 200, body: `{}`, unknown: true},
			{name: "other result", status: 200, body: `{"result":"synthetic private fixture"}`, unknown: true},
			{name: "failed no validations", status: 200, body: `{"result":"failed"}`, unknown: true},
			{name: "conflicting result", status: 200, body: `{"result":"failed","Result":"saved"}`, unknown: true},
			{name: "Unicode duplicate result", status: 200, body: `{"result":"saved","reſult":"failed"}`, unknown: true},
			{name: "Unicode duplicate validations", status: 200, body: `{"result":"saved","validations":{},"validationſ":{"x":"y"}}`, unknown: true},
			{name: "Unicode saved alias", status: 200, body: `{"reſult":"saved"}`, success: true},
			{name: "conflicting validations", status: 200, body: `{"result":"saved","validations":{"x":"y"}}`, unknown: true},
			{name: "oversized", status: 200, body: `{"result":"saved"}`, oversized: true, unknown: true},
			{name: "cancel before", cancelBefore: true},
			{name: "cancel during", cancelDuring: true, unknown: true},
		} {
			mode := "add"
			path := "/api/trust/cert/add"
			rows := `{"rows":[]}`
			if update {
				mode = "set"
				path = "/api/trust/cert/set/fixture"
				rows = `{"rows":[{"uuid":"fixture","descr":"certpush"}]}`
			}
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var trace []string
				client := &http.Client{Transport: saveTransport(func(r *http.Request) (*http.Response, error) {
					trace = append(trace, r.Method+" "+r.URL.Path)
					if r.Body != nil {
						defer r.Body.Close()
					}
					u, p, ok := r.BasicAuth()
					if !ok || u != "fixture-key" || p != "fixture-secret" {
						t.Error("authentication changed")
					}
					resp := func(status int, body io.ReadCloser) *http.Response {
						return &http.Response{StatusCode: status, Header: make(http.Header), Body: body}
					}
					if r.URL.Path == "/api/trust/cert/search" {
						if tc.cancelBefore {
							cancel()
						}
						return resp(200, io.NopCloser(strings.NewReader(rows))), nil
					}
					if r.URL.Path == "/api/core/service/restart/webgui" {
						return resp(200, io.NopCloser(strings.NewReader("{}"))), nil
					}
					if r.URL.Path != path || r.Method != "POST" {
						t.Error("unexpected request")
						return nil, errors.New("unexpected fixture")
					}
					if r.GetBody != nil {
						t.Error("save body can be replayed")
					}
					if tc.cancelDuring {
						cancel()
						return nil, errors.Join(context.Canceled, errors.New("private fixture"))
					}
					if tc.drop {
						return nil, errors.New("private fixture")
					}
					if tc.truncate {
						return resp(200, interruptedSaveBody{}), nil
					}
					body := tc.body
					if tc.oversized {
						body += strings.Repeat(" ", (8<<20)+1)
					}
					res := resp(tc.status, io.NopCloser(strings.NewReader(body)))
					res.Header.Set("Location", "/redirect")
					return res, nil
				})}
				d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: "fixture-key", APISecret: "fixture-secret", RestartWebGUI: true, HTTPClient: client})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(ctx, cert)
				if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.Canceled) != (tc.cancelBefore || tc.cancelDuring) {
					t.Errorf("wrong disposition: success=%t unknown=%t canceled=%t", err == nil, errors.Is(err, certpush.ErrOutcomeUnknown), errors.Is(err, context.Canceled))
				}
				if err != nil && strings.Contains(err.Error(), "private fixture") {
					t.Error("device detail leaked")
				}
				want := []string{"GET /api/trust/cert/search"}
				if !tc.cancelBefore {
					want = append(want, "POST "+path)
				}
				if tc.success {
					want = append(want, "POST /api/core/service/restart/webgui")
				}
				if strings.Join(trace, "|") != strings.Join(want, "|") {
					t.Errorf("unexpected request trace: %v", trace)
				}
				if d.Created != (tc.success && !update) {
					t.Error("creation status changed without confirmed save")
				}
			})
		}
	}
}

type stopOnEOFBody struct {
	io.Reader
	stop func()
}

func (b stopOnEOFBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF {
		b.stop()
	}
	return n, err
}
func (b stopOnEOFBody) Close() error { return nil }

// A buffered definitive response can arrive after cancellation. Only
// the subsequent restart must be suppressed; the save's outcome remains
// independently known. Virtual time keeps deadline tests deterministic.
func TestInstallBufferedSaveCancellation(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	for _, body := range []struct {
		name, reply    string
		saved, unknown bool
	}{
		{"saved", `{"result":"saved"}`, true, false},
		{"refused", `{"result":"failed","validations":{"fixture":"private fixture"}}`, false, false},
		{"ambiguous", `{"result":null}`, false, true},
	} {
		for _, deadline := range []bool{false, true} {
			for _, stopAtEOF := range []bool{false, true} {
				for _, restart := range []bool{false, true} {
					for _, update := range []bool{false, true} {
						name := fmt.Sprintf("%s/deadline=%t/body=%t/restart=%t/update=%t", body.name, deadline, stopAtEOF, restart, update)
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
								rows := `{"rows":[]}`
								path := "/api/trust/cert/add"
								if update {
									rows = `{"rows":[{"uuid":"fixture","descr":"certpush"}]}`
									path = "/api/trust/cert/set/fixture"
								}
								var calls []string
								client := &http.Client{Transport: saveTransport(func(r *http.Request) (*http.Response, error) {
									calls = append(calls, r.Method+" "+r.URL.Path)
									if r.Body != nil {
										r.Body.Close()
									}
									resp := func(b io.ReadCloser) *http.Response {
										return &http.Response{StatusCode: 200, Header: make(http.Header), Body: b}
									}
									switch r.URL.Path {
									case "/api/trust/cert/search":
										return resp(io.NopCloser(strings.NewReader(rows))), nil
									case path:
										if ctx.Err() != nil {
											t.Error("save dispatched after cancellation")
										}
										if stopAtEOF {
											return resp(stopOnEOFBody{strings.NewReader(body.reply), stop}), nil
										}
										stop()
										return resp(io.NopCloser(strings.NewReader(body.reply))), nil
									default:
										t.Error("unexpected subsequent mutation")
										return resp(io.NopCloser(strings.NewReader("{}"))), nil
									}
								})}
								d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: "fixture-key", APISecret: "fixture-secret", RestartWebGUI: restart, HTTPClient: client})
								if err != nil {
									t.Fatal(err)
								}
								err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
								success := body.saved && !restart
								wantMarker := body.unknown || (body.saved && restart)
								if (err == nil) != success || errors.Is(err, marker) != wantMarker || errors.Is(err, certpush.ErrOutcomeUnknown) != body.unknown {
									t.Error("incorrect buffered save disposition")
								}
								if body.saved && restart && (err == nil || !strings.Contains(err.Error(), "certificate saved; web GUI restart not started")) {
									t.Error("missing incomplete restart diagnostic")
								}
								if err != nil && strings.Contains(err.Error(), "private fixture") {
									t.Error("private reply leaked")
								}
								if d.Created != (body.saved && !update) {
									t.Error("incorrect confirmed creation status")
								}
								if strings.Join(calls, "|") != "GET /api/trust/cert/search|POST "+path {
									t.Errorf("unexpected trace: %v", calls)
								}
							})
						})
					}
				}
			}
		}
	}
}

// Explicit TLS verification failed before the write. Preserve its sanitized
// concrete type so callers can distinguish refusal from an uncertain outcome.
func TestInstallSaveTrustFailure(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	privateCert := &x509.Certificate{DNSNames: []string{"private.test"}}
	for _, tc := range []struct {
		name   string
		reason error
		check  func(error) bool
	}{
		{"TLS", &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{privateCert}, Err: errors.New("private fixture")}, func(err error) bool {
			var v *tls.CertificateVerificationError
			return errors.As(err, &v) && len(v.UnverifiedCertificates) == 0 && v.Err != nil
		}},
		{"hostname", x509.HostnameError{Certificate: privateCert, Host: "private fixture"}, func(err error) bool {
			var v x509.HostnameError
			return errors.As(err, &v) && v.Host == "" && len(v.Certificate.DNSNames) == 0
		}},
		{"unknown CA pointer", &x509.UnknownAuthorityError{Cert: privateCert}, func(err error) bool {
			var v x509.UnknownAuthorityError
			return errors.As(err, &v) && v.Cert == nil
		}},
	} {
		for _, wrapped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/wrapped=%t", tc.name, wrapped), func(t *testing.T) {
				var calls []string
				client := &http.Client{Transport: saveTransport(func(r *http.Request) (*http.Response, error) {
					calls = append(calls, r.Method+" "+r.URL.Path)
					if r.Body != nil {
						r.Body.Close()
					}
					if r.URL.Path == "/api/trust/cert/search" {
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"rows":[]}`))}, nil
					}
					if wrapped {
						return nil, fmt.Errorf("private fixture: %w", tc.reason)
					}
					return nil, tc.reason
				})}
				d, err := New(Config{BaseURL: "https://fixture.example.test", RestartWebGUI: true, HTTPClient: client})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !tc.check(err) || strings.Contains(err.Error(), "private") {
					t.Error("trust disposition or privacy lost")
				}
				if d.Created || strings.Join(calls, "|") != "GET /api/trust/cert/search|POST /api/trust/cert/add" {
					t.Error("unexpected mutation or creation state")
				}
			})
		}
	}
}
