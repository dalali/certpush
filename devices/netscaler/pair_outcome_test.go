package netscaler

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
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

type pairFixtureTransport func(*http.Request) (*http.Response, error)

func (f pairFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func pairReply(req *http.Request, code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}
}

type pairFaultBody struct{ err error }

func (b pairFaultBody) Read([]byte) (int, error) { return 0, b.err }
func (b pairFaultBody) Close() error             { return nil }

const (
	newCert = "certpush-4b5e57f6eb2f42b9-" + fixtureGeneration + ".crt"
	newKey  = "certpush-4b5e57f6eb2f42b9-" + fixtureGeneration + ".key"
)

func pairRecord(cert, key string) string {
	return fmt.Sprintf(`{"errorcode":0,"sslcertkey":[{"certkey":"web","cert":%q,"key":%q}]}`, cert, key)
}

func TestPairWriteOutcomeMatrix(t *testing.T) {
	leaf, key := testcert.SelfSigned("device.example.com")
	for _, existing := range []bool{false, true} {
		mode := "create"
		if existing {
			mode = "update"
		}
		t.Run(mode, func(t *testing.T) {
			for _, tc := range []struct {
				name                                 string
				code, readCode                       int
				body, readBody                       string
				changeErr, readErr, bodyReadErr      error
				cancelAt                             string
				readRedirect, ambiguousReceipt       bool
				wantUnknown, success, refuse, remove bool
				want                                 string
			}{
				{name: "new pair readback not whole install", code: 500, readBody: pairRecord(sslDir+"/"+newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "mixed certificate", code: 409, readBody: pairRecord(newCert, "old.key"), wantUnknown: true, want: "inspect the pair before retrying"},
				{name: "mixed key", code: 403, readBody: pairRecord("old.crt", newKey), wantUnknown: true, want: "inspect the pair before retrying"},
				{name: "swapped file roles", code: 400, readBody: pairRecord(newKey, newCert), wantUnknown: true, want: "inspect the pair before retrying"},
				{name: "empty pair", code: 500, readBody: pairRecord("", ""), wantUnknown: true, want: "didn't say which files it uses"},
				{name: "empty list", code: 408, readBody: `{"errorcode":0,"sslcertkey":[]}`, wantUnknown: true, want: "didn't say which files it uses"},
				{name: "missing key", code: 429, readBody: `{"sslcertkey":[{"certkey":"web","cert":"old.crt"}]}`, wantUnknown: true, want: "didn't say which files it uses"},
				{name: "invalid readback", code: 500, readBody: "fixture-private-invalid", wantUnknown: true, want: "could not be read again"},
				{name: "wrong pair name", code: 500, readBody: `{"sslcertkey":[{"certkey":"other","cert":"old.crt","key":"old.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "multiple pair records", code: 500, readBody: `{"sslcertkey":[{"certkey":"web","cert":"old.crt","key":"old.key"},{"certkey":"web","cert":"new.crt","key":"new.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "duplicate pair name", code: 500, readBody: `{"sslcertkey":[{"certkey":"other","CERTKEY":"web","cert":"old.crt","key":"old.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "duplicate pair cert", code: 500, readBody: `{"sslcertkey":[{"certkey":"web","cert":"new.crt","CERT":"old.crt","key":"old.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "partial readback", code: 500, readCode: 206, readBody: pairRecord("old.crt", "old.key"), wantUnknown: true, want: "could not be read again"},
				{name: "redirected readback", code: 500, readCode: 302, readRedirect: true, wantUnknown: true, want: "could not be read again"},
				{name: "oversized readback", code: 500, readBody: pairRecord("old.crt", "old.key") + strings.Repeat(" ", maxPairReply) + "x", wantUnknown: true, want: "could not be read again"},
				{name: "oversized missing receipt", code: 500, readCode: 599, readBody: `{"errorcode":1540}` + strings.Repeat(" ", maxPairReply) + "x", wantUnknown: true, want: "could not be read again"},
				{name: "contradictory readback", code: 500, readBody: `{"errorcode":269,"sslcertkey":[{"certkey":"web","cert":"old.crt","key":"old.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "success code error severity old readback", code: 500, readBody: `{"errorcode":0,"severity":"ERROR","sslcertkey":[{"certkey":"web","cert":"old.crt","key":"old.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "statusless error severity old readback", code: 500, readBody: `{"severity":"ERROR","sslcertkey":[{"certkey":"web","cert":"old.crt","key":"old.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "old readback mixed envelope", code: 500, readBody: `{"errorcode":0,"result":[{"errorcode":269}],"sslcertkey":[{"certkey":"web","cert":"old.crt","key":"old.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "old readback nested error", code: 500, readBody: `{"sslcertkey":[{"certkey":"web","cert":"old.crt","key":"old.key","errorcode":269}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "old readback null key", code: 500, readBody: `{"sslcertkey":[{"certkey":"web","cert":"old.crt","key":null}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "empty readback object", code: 500, readBody: `{}`, wantUnknown: true, want: "could not be read again"},
				{name: "null resource old readback", code: 500, readBody: `{"errorcode":0,"sslcertkey":null}`, wantUnknown: true, want: "could not be read again"},
				{name: "contradictory 599 missing receipt", code: 500, readCode: 599, readBody: `{"errorcode":1540,"severity":"NONE"}`, wantUnknown: true, want: "could not be read again"},
				{name: "contradictory 404 missing resource", code: 500, readCode: 404, readBody: `{"errorcode":258,"severity":"ERROR","sslcertkey":[{"certkey":"web","cert":"old.crt","key":"old.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "contradictory 599 refusal", code: 599, body: `{"errorcode":269,"severity":"NONE"}`, readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "contradictory 599 with contradictory old readback", code: 599, body: `{"errorcode":269,"severity":"NONE"}`, readBody: `{"errorcode":0,"severity":"ERROR","sslcertkey":[{"certkey":"web","cert":"old.crt","key":"old.key"}]}`, wantUnknown: true, want: "could not be read again"},
				{name: "contradictory 403 refusal mixed resource", code: 403, body: `{"errorcode":269,"severity":"ERROR","sslcertkey":[]}`, readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "timeout NITRO response", code: 408, body: `{"errorcode":269,"severity":"ERROR"}`, readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "throttled NITRO response", code: 429, body: `{"errorcode":269,"severity":"ERROR"}`, readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "oversized refusal", code: 599, body: `{"errorcode":269}` + strings.Repeat(" ", maxPairReply) + "x", readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "duplicate refusal code", code: 599, body: `{"errorcode":0,"ERRORCODE":269}`, readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "unverified transport refusal", code: 599, changeErr: fmt.Errorf("fixture-private-transport: %w", &httpx.StatusError{Code: 599, Body: `{"errorcode":269,"message":"fixture-private-refusal"}`}), readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "unverified reader refusal", code: 599, bodyReadErr: fmt.Errorf("fixture-private-reader: %w", &httpx.StatusError{Code: 599, Body: `{"errorcode":269,"message":"fixture-private-refusal"}`}), readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},

				{name: "readback status", code: 400, readCode: 401, readBody: "fixture-private-readback", wantUnknown: true, want: "could not be read again"},
				{name: "readback drop", code: 500, readErr: fmt.Errorf("fixture-private-readback: %w", io.EOF), wantUnknown: true, want: "could not be read again"},
				{name: "readback trust", code: 409, readErr: &tls.CertificateVerificationError{Err: x509.HostnameError{Host: "fixture-private-host", Certificate: &x509.Certificate{DNSNames: []string{"fixture-private-cert"}}}}, wantUnknown: true, want: "could not be read again"},
				{name: "readback cancellation", code: 500, readErr: errors.Join(context.Canceled, context.DeadlineExceeded, errors.New("fixture-private-readback")), wantUnknown: true, want: "could not be read again"},
				{name: "caller stop after change", code: 500, cancelAt: "change", readErr: context.Canceled, wantUnknown: true, want: "could not be read again"},
				{name: "caller stop during complete readback", code: 500, cancelAt: "readback", readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "lost write", changeErr: fmt.Errorf("fixture-private-write: %w", io.ErrUnexpectedEOF), readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "joined safe causes", changeErr: errors.Join(io.EOF, context.Canceled, context.DeadlineExceeded, errors.New("fixture-private-write")), readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "definitive old pair", code: 500, readBody: pairRecord("old.crt", "old.key"), remove: true},
				{name: "definitive absent pair", code: 409, readCode: 404, readBody: `{"errorcode":258}`, remove: true},
				{name: "explicit NITRO refusal", code: 599, body: `{"errorcode":269,"message":"fixture-private-refusal"}`, refuse: true, remove: true},
				{name: "explicit NITRO 403 refusal", code: 403, body: `{"errorcode":269,"severity":"ERROR","message":"fixture-private-refusal"}`, refuse: true, remove: true},
				{name: "definitive structured old pair", code: 500, readBody: `{"errorcode":0,"severity":"NONE","sslcertkey":[{"certkey":"web","cert":"old.crt","key":"old.key"}]}`, remove: true},
				{name: "definitive structured absent pair", code: 500, readCode: 599, readBody: `{"errorcode":1540,"severity":"ERROR","message":"fixture-private-refusal"}`, remove: true},
				{name: "caller stop during explicit refusal", code: 599, body: `{"errorcode":269,"message":"fixture-private-refusal"}`, refuse: true, remove: true, cancelAt: "change"},
				{name: "caller stop during definitive old readback", code: 500, readBody: pairRecord("old.crt", "old.key"), remove: true, cancelAt: "readback"},
				{name: "caller stop during definitive absent readback", code: 409, readCode: 404, readBody: `{"errorcode":258}`, remove: true, cancelAt: "readback"},
				{name: "caller stop during definite cleanup", code: 500, readBody: pairRecord("old.crt", "old.key"), remove: true, cancelAt: "cleanup"},
				{name: "gateway ambiguous NITRO response", code: 503, body: `{"errorcode":269,"message":"fixture-private-refusal"}`, readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "gateway definitive old pair", code: 502, readBody: pairRecord("old.crt", "old.key"), remove: true},
				{name: "gateway definitive absent pair", code: 504, readCode: 404, readBody: `{"errorcode":258}`, remove: true},
				{name: "gateway bare 404 remains unknown", code: 504, readCode: 404, wantUnknown: true, want: "could not be read again"},
				{name: "ordinary bare 404 remains unknown", code: 409, readCode: 404, wantUnknown: true, want: "could not be read again"},
				{name: "404 with other NITRO code remains unknown", code: 504, readCode: 404, readBody: `{"errorcode":269}`, wantUnknown: true, want: "could not be read again"},
				{name: "404 duplicate missing code remains unknown", code: 504, readCode: 404, readBody: `{"errorcode":269,"ERRORCODE":258}`, wantUnknown: true, want: "could not be read again"},
				{name: "599 definitive missing pair", code: 504, readCode: 599, readBody: `{"errorcode":1540}`, remove: true},
				{name: "dropped write definitive old pair", changeErr: io.EOF, readBody: pairRecord("old.crt", "old.key"), remove: true},
				{name: "gateway unconfirmed new pair", code: 503, readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "gateway unconfirmed readback", code: 504, readErr: io.EOF, wantUnknown: true, want: "could not be read again"},
				{name: "custom transport dial old pair", changeErr: &net.OpError{Op: "dial", Err: io.EOF}, readBody: pairRecord("old.crt", "old.key"), remove: true},
				{name: "custom transport trust absent pair", changeErr: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, readCode: 404, readBody: `{"errorcode":258}`, remove: true},
				{name: "response read dial old pair", code: 200, bodyReadErr: &net.OpError{Op: "dial", Err: io.EOF}, readBody: pairRecord("old.crt", "old.key"), wantUnknown: true, ambiguousReceipt: true, want: "new files stay"},
				{name: "wrapped redirect transport new pair", code: 307, changeErr: fmt.Errorf("fixture-private-redirect: %w", &httpx.StatusError{Code: 307, Body: `{"errorcode":269,"message":"fixture-private-refusal"}`}), readBody: pairRecord(newCert, newKey), wantUnknown: true, want: "finish the chain and save"},
				{name: "wrapped redirect body new pair", code: 200, bodyReadErr: fmt.Errorf("fixture-private-redirect: %w", &httpx.StatusError{Code: 307, Body: `{"errorcode":269,"message":"fixture-private-refusal"}`}), readBody: pairRecord(newCert, newKey), wantUnknown: true, ambiguousReceipt: true, want: "new files stay"},
				{name: "wrapped redirect transport old pair", code: 307, changeErr: fmt.Errorf("fixture-private-redirect: %w", &httpx.StatusError{Code: 307, Body: `{"errorcode":269,"message":"fixture-private-refusal"}`}), readBody: pairRecord("old.crt", "old.key"), remove: true},
				{name: "wrapped redirect body absent pair", code: 200, bodyReadErr: fmt.Errorf("fixture-private-redirect: %w", &httpx.StatusError{Code: 307, Body: `{"errorcode":269,"message":"fixture-private-refusal"}`}), readCode: 404, readBody: `{"errorcode":258}`, wantUnknown: true, ambiguousReceipt: true, want: "new files stay"},
				{name: "completed status-only receipt", success: true},
				{name: "completed structured receipt", body: `{"errorcode":0,"severity":"NONE","message":"synthetic success"}`, success: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					var uploads, writes, reads, deletes, saves int
					client := &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
						if r.Header.Get("X-NITRO-USER") != "fixture" || r.Header.Get("X-NITRO-PASS") != "fixture" {
							t.Error("missing authentication headers")
						}
						p := strings.TrimPrefix(r.URL.Path, "/nitro/v1/config")
						switch {
						case r.Method == http.MethodPost && p == "/systemfile":
							uploads++
							return pairReply(r, 201, ""), nil
						case r.Method == http.MethodGet && p == "/sslcertkey/web":
							reads++
							if reads == 1 {
								if existing {
									return pairReply(r, 200, pairRecord("old.crt", "old.key")), nil
								}
								return pairReply(r, 599, `{"errorcode":1540}`), nil
							}
							if tc.cancelAt == "readback" {
								cancel()
							}
							if tc.readErr != nil {
								return nil, tc.readErr
							}
							code := tc.readCode
							if code == 0 {
								code = 200
							}
							response := pairReply(r, code, tc.readBody)
							if tc.readRedirect {
								response.Header.Set("Location", "/nitro/v1/config/sslcertkey/other")
							}
							return response, nil
						case r.Method == http.MethodPost && p == "/sslcertkey":
							writes++
							var raw map[string]map[string]any
							if err := json.NewDecoder(r.Body).Decode(&raw); err != nil || raw["sslcertkey"]["certkey"] != "web" || raw["sslcertkey"]["cert"] != newCert || raw["sslcertkey"]["key"] != newKey || (raw["sslcertkey"]["nodomaincheck"] == true) != existing {
								t.Error("wrong final pair payload")
							}
							if (r.URL.Query().Get("action") == "update") != existing {
								t.Error("wrong final write action")
							}
							if tc.cancelAt == "change" {
								cancel()
							}
							if tc.changeErr != nil {
								return nil, tc.changeErr
							}
							code := tc.code
							if tc.success {
								code = http.StatusOK
								if !existing {
									code = http.StatusCreated
								}
							}
							body := tc.body
							if body == "" && !tc.success {
								body = "fixture-private-write"
							}
							if tc.bodyReadErr != nil {
								reply := pairReply(r, code, body)
								reply.Body = pairFaultBody{tc.bodyReadErr}
								return reply, nil
							}
							return pairReply(r, code, body), nil
						case r.Method == http.MethodDelete && strings.HasPrefix(p, "/systemfile/"):
							deletes++
							if tc.cancelAt == "cleanup" {
								cancel()
							}
							return pairReply(r, 200, ""), nil
						case r.Method == http.MethodPost && p == "/nsconfig":
							saves++
							return pairReply(r, 200, ""), nil
						case r.Method == http.MethodGet && (p == "/systemfile" || p == "/sslcertkey"):
							return pairReply(r, 200, "{}"), nil
						default:
							t.Error("unexpected operation")
							return pairReply(r, 400, ""), nil
						}
					})}
					d, err := New(Config{BaseURL: "https://fixture.example.test", CertKey: "web", Username: "fixture", Password: "fixture", Save: true, nonce: fixedNonce, HTTPClient: client})
					if err != nil {
						t.Fatal(err)
					}
					err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
					if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.wantUnknown {
						t.Errorf("wrong disposition success=%t unknown=%t", err == nil, errors.Is(err, certpush.ErrOutcomeUnknown))
					}
					wantReads, wantDeletes, wantSaves := 2, 0, 0
					if tc.refuse || tc.success || tc.ambiguousReceipt {
						wantReads = 1
					}
					if tc.remove {
						wantDeletes = 2
					}
					if tc.success {
						wantSaves = 1
					}
					if uploads != 2 || writes != 1 || reads != wantReads || deletes != wantDeletes || saves != wantSaves {
						t.Errorf("changed operation trace: uploads=%d writes=%d reads=%d deletes=%d saves=%d", uploads, writes, reads, deletes, saves)
					}
					var refusal interface{ DeviceRefused() }
					if errors.As(err, &refusal) != tc.remove {
						t.Error("definitive failure marker does not match disposition")
					}
					if err == nil {
						return
					}
					if tc.want != "" && (!strings.Contains(err.Error(), tc.want) || !strings.Contains(devmsg.Safe(err), tc.want)) {
						t.Error("lost recovery guidance")
					}
					assertPairSafe(t, err)
					wantStatus := tc.code
					if tc.bodyReadErr != nil && !tc.ambiguousReceipt {
						var source *httpx.StatusError
						if errors.As(tc.bodyReadErr, &source) {
							wantStatus = source.Code
						} else {
							wantStatus = 0
						}
					}
					if wantStatus != 0 {
						var status devmsg.HTTPStatuser
						if !errors.As(err, &status) || status.HTTPStatus() != wantStatus {
							t.Error("lost original HTTP status")
						}
					}
					if strings.HasPrefix(tc.name, "wrapped redirect") || strings.HasPrefix(tc.name, "unverified ") {
						var vendor devmsg.VendorCoder
						if errors.As(err, &vendor) {
							t.Error("unverified receipt misclassified as an explicit NITRO refusal")
						}
					}
					if tc.refuse {
						var vendor devmsg.VendorCoder
						if !errors.As(err, &vendor) || vendor.VendorCode() != "269" {
							t.Error("lost explicit NITRO error code")
						}
					}
					if tc.cancelAt != "" || errors.Is(tc.changeErr, context.Canceled) || errors.Is(tc.readErr, context.Canceled) {
						if !errors.Is(err, context.Canceled) {
							t.Error("lost caller cancellation marker")
						}
					}
					for _, marker := range []error{context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF} {
						if (errors.Is(tc.changeErr, marker) || errors.Is(tc.readErr, marker) || errors.Is(tc.bodyReadErr, marker)) && !errors.Is(err, marker) {
							t.Error("lost safe source or readback marker")
						}
					}
					if tc.name == "readback trust" {
						var trust *tls.CertificateVerificationError
						if !errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0 {
							t.Error("lost or unsafe readback trust cause")
						}
					}
				})
			}
		})
	}
}

// No raw response body, URL wrapper, transport text or certificate details
// may survive anywhere in the error exposed by the final pair change.
func assertPairSafe(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), "fixture-private") || strings.Contains(devmsg.Safe(err), "fixture-private") {
		t.Error("unsafe diagnostic text retained")
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		t.Error("raw URL error retained in cause tree")
	}
	if status, ok := err.(*httpx.StatusError); ok && status.Body != "" {
		t.Error("raw status body retained in cause tree")
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		assertPairSafe(t, e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertPairSafe(t, child)
		}
	}
}
func TestPairWriteRedirectNeverReplays(t *testing.T) {
	base, f := fake(t, map[string]map[string]string{"web": {"cert": "old.crt", "key": "old.key"}})
	var writes, redirected atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/replay" {
			redirected.Add(1)
			w.WriteHeader(201)
			return
		}
		if r.URL.RequestURI() == "/nitro/v1/config/sslcertkey?action=update" {
			writes.Add(1)
			base.Config.Handler.ServeHTTP(httptest.NewRecorder(), r)
			http.Redirect(w, r, "/replay", http.StatusTemporaryRedirect)
			return
		}
		base.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	leaf, key := testcert.SelfSigned("device.example.com")
	d, err := New(Config{BaseURL: srv.URL, CertKey: "web", Username: "nsroot", Password: "pw", HTTPClient: srv.Client(), Save: true, nonce: fixedNonce})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || writes.Load() != 1 || redirected.Load() != 0 {
		t.Error("redirect was replayed or not unconfirmed")
	}
	if f.certkeys["web"]["cert"] != newCert || f.certkeys["web"]["key"] != newKey {
		t.Fatal("fixture pair did not switch")
	}
	for _, call := range f.calls {
		if strings.Contains(call, "action=save") || strings.HasPrefix(call, "DELETE ") {
			t.Fatal("unexpected mutation after unconfirmed update")
		}
	}
}

func TestPairStandardTransportPredispatch(t *testing.T) {
	base, f := fake(t, map[string]map[string]string{"web": {"cert": "old.crt", "key": "old.key"}})
	client := base.Client()
	tr := client.Transport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	var dials atomic.Int32
	dialer := &net.Dialer{}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if dials.Add(1) == 4 { // uploads, initial read, then the pair write's dial
			return nil, &net.OpError{Op: "dial", Err: io.EOF}
		}
		return dialer.DialContext(ctx, network, address)
	}
	client.Transport = tr
	defer tr.CloseIdleConnections()
	d, err := New(Config{BaseURL: base.URL, CertKey: "web", Username: "nsroot", Password: "pw", HTTPClient: client, Save: true, nonce: fixedNonce})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("device.example.com")
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	var refusal interface{ DeviceRefused() }
	if err == nil || errors.As(err, &refusal) || errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, io.EOF) {
		t.Fatal("predispatch failure with old readback was not preserved")
	}
	var reads, deletes int
	for _, call := range f.calls {
		if strings.Contains(call, "/sslcertkey/web") && strings.HasPrefix(call, "GET ") {
			reads++
		}
		if strings.HasPrefix(call, "DELETE ") {
			deletes++
		}
		if strings.HasPrefix(call, "POST ") && strings.Contains(call, "/sslcertkey") {
			t.Fatal("pair change reached the fixture")
		}
	}
	if reads != 2 || deletes != 2 {
		t.Fatalf("predispatch readback/cleanup trace changed: reads=%d deletes=%d", reads, deletes)
	}
}
