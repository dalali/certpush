package dataplane

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

const privateWrite = "fixture-private-write"

type writeTransport func(*http.Request) (*http.Response, error)

func (f writeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type writeBrokenBody struct{}

func (writeBrokenBody) Read([]byte) (int, error) {
	return 0, fmt.Errorf("%s: %w", privateWrite, io.ErrUnexpectedEOF)
}
func (writeBrokenBody) Close() error { return nil }

func writeReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

// The endpoint, version and force_reload request parameters, payload types,
// and synchronous status acknowledgement are documented at:
// https://www.haproxy.com/documentation/haproxy-data-plane-api/tutorials/certificates/
// All response bodies, failures, and certificates are independently synthetic.
func TestWriteAndReloadOutcome(t *testing.T) {
	leaf, key := testcert.SelfSigned("listener.example.test")
	chain, _ := testcert.SelfSigned("chain.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key, ChainPEM: chain}
	for _, create := range []bool{true, false} {
		mode := "update"
		method, path, wantStatus := http.MethodPut, storagePath+"/"+fixtureName, http.StatusOK
		otherStatus := http.StatusCreated
		if create {
			mode = "create"
			method, path, wantStatus = http.MethodPost, storagePath, http.StatusCreated
			otherStatus = http.StatusOK
		}
		for _, tc := range []struct {
			name, fault                              string
			status                                   int
			unknown, success, before, stop, deadline bool
			cause                                    error
		}{
			{name: "confirmed", status: wantStatus, success: true},
			{name: "confirmed without usable body", status: wantStatus, fault: "body", success: true},
			{name: "confirmed after cancellation", status: wantStatus, success: true, stop: true},
			{name: "confirmed after deadline", status: wantStatus, success: true, stop: true, deadline: true},
			{name: "asynchronous 202", status: 202, unknown: true},
			{name: "unexpected operation status", status: otherStatus, unknown: true},
			{name: "unexpected 204", status: 204, unknown: true},
			{name: "informational", status: 101, unknown: true},
			{name: "HTTP 400", status: 400},
			{name: "HTTP 403 with unreadable body", status: 403, fault: "body"},
			{name: "HTTP 409 version refusal", status: 409},
			{name: "HTTP 408", status: 408, unknown: true},
			{name: "HTTP 401 buffered", status: 401, stop: true},
			{name: "HTTP 409 buffered deadline", status: 409, stop: true, deadline: true},
			{name: "HTTP 302 redirect", status: 302, fault: "redirect"},
			{name: "HTTP 307 redirect", status: 307, fault: "redirect"},
			{name: "HTTP 308 redirect", status: 308, fault: "redirect"},
			{name: "HTTP 307 external redirect", status: 307, fault: "external redirect"},
			{name: "HTTP 500", status: 500, unknown: true},
			{name: "HTTP 502", status: 502, unknown: true},
			{name: "HTTP 503", status: 503, unknown: true},
			{name: "HTTP 504", status: 504, unknown: true},
			{name: "HTTP 502 buffered cancellation", status: 502, unknown: true, stop: true},
			{name: "HTTP 503 buffered deadline", status: 503, unknown: true, stop: true, deadline: true},
			{name: "202 buffered cancellation", status: 202, unknown: true, stop: true},
			{name: "unexpected status buffered deadline", status: otherStatus, unknown: true, stop: true, deadline: true},
			{name: "connection lost", fault: "transport", unknown: true, cause: io.EOF},
			{name: "truncated transport reply", fault: "transport", unknown: true, cause: io.ErrUnexpectedEOF},
			{name: "connection reset", fault: "transport", unknown: true, cause: syscall.ECONNRESET},
			{name: "transport deadline", fault: "transport", unknown: true, cause: os.ErrDeadlineExceeded},
			{name: "transport cancellation", fault: "transport", unknown: true, cause: context.Canceled},
			{name: "opaque transport", fault: "opaque", unknown: true},
			{name: "DNS failure", fault: "dns", unknown: true},
			{name: "drop with caller cancellation", fault: "transport", unknown: true, cause: io.EOF, stop: true},
			{name: "drop with caller deadline", fault: "transport", unknown: true, cause: io.EOF, stop: true, deadline: true},
			{name: "TLS trust", fault: "tls"},
			{name: "x509 unknown authority", fault: "authority"},
			{name: "x509 hostname", fault: "hostname"},
			{name: "x509 invalid", fault: "invalid"},
			{name: "x509 system roots", fault: "roots"},
			{name: "cancel before write", before: true},
			{name: "deadline before write", before: true, deadline: true},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					marker := error(context.Canceled)
					if tc.deadline {
						cancel()
						ctx, cancel = context.WithTimeout(t.Context(), time.Second)
						marker = context.DeadlineExceeded
					}
					defer cancel()
					stop := func() {
						if tc.deadline {
							<-ctx.Done()
						} else {
							cancel()
						}
					}
					item := storagePath + "/" + fixtureName
					var calls []string
					d, err := New(Config{BaseURL: "https://api.example.test", Username: "fixture-user", Password: fixturePass, CertName: fixtureName, VerifyAddr: "listener.example.test:443"})
					if err != nil {
						t.Fatal(err)
					}
					client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
						t.Error("mutation invoked supplied redirect callback")
						return nil
					}, Transport: writeTransport(func(r *http.Request) (*http.Response, error) {
						call := r.Method + " " + r.URL.Path
						calls = append(calls, call)
						u, p, ok := r.BasicAuth()
						if !ok || u != "fixture-user" || p != fixturePass {
							t.Error("request authentication changed")
						}
						if r.Body != nil {
							defer r.Body.Close()
						}
						switch call {
						case "GET " + item:
							status := 200
							if create {
								status = 404
							}
							return writeReply(status, ""), nil
						case "GET " + versionPath:
							if tc.before {
								stop()
							}
							return writeReply(200, "42"), nil
						case method + " " + path:
							if r.GetBody != nil {
								t.Error("mutation exposes replay body")
							}
							if r.URL.Query().Get("version") != "42" || r.URL.Query().Get("force_reload") != "true" {
								t.Error("version/reload request changed")
							}
							payload := io.Reader(r.Body)
							if create {
								media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
								if err != nil || media != "multipart/form-data" {
									t.Fatal("wrong media type")
								}
								mr := multipart.NewReader(r.Body, params["boundary"])
								part, err := mr.NextPart()
								if err != nil || part.FormName() != "file_upload" || part.FileName() != fixtureName {
									t.Fatal("wrong multipart upload")
								}
								defer part.Close()
								payload = part
							} else if r.Header.Get("Content-Type") != "text/plain" {
								t.Error("wrong replacement media type")
							}
							got, err := io.ReadAll(payload)
							want := append(bytes.Clone(cert.FullChain()), '\n')
							want = append(want, cert.KeyPEM...)
							if err != nil || !bytes.Equal(got, want) {
								t.Error("write payload changed")
							}
							if tc.stop {
								stop()
							}
							switch tc.fault {
							case "transport":
								return nil, fmt.Errorf("%s: %w", privateWrite, tc.cause)
							case "opaque":
								return nil, errors.New(privateWrite)
							case "dns":
								return nil, &net.DNSError{Name: privateWrite, Err: privateWrite, IsNotFound: true}
							case "tls":
								return nil, &tls.CertificateVerificationError{Err: errors.New(privateWrite), UnverifiedCertificates: []*x509.Certificate{{DNSNames: []string{privateWrite}}}}
							case "authority":
								return nil, x509.UnknownAuthorityError{Cert: &x509.Certificate{DNSNames: []string{privateWrite}}}
							case "hostname":
								return nil, x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{privateWrite}}, Host: privateWrite}
							case "invalid":
								return nil, x509.CertificateInvalidError{Reason: x509.Expired, Detail: privateWrite}
							case "roots":
								return nil, x509.SystemRootsError{Err: errors.New(privateWrite)}
							}
							resp := writeReply(tc.status, privateWrite)
							switch tc.fault {
							case "body":
								resp.Body = writeBrokenBody{}
							case "redirect":
								resp.Header = http.Header{"Location": {"/fixture-replay?marker=" + privateWrite}}
							case "external redirect":
								resp.Header = http.Header{"Location": {"https://other.example.test/fixture-replay"}}
							}
							return resp, nil
						default:
							t.Error("unexpected additional API call")
							return writeReply(200, ""), nil
						}
					})}
					d.client = client
					err = d.Install(ctx, cert)
					if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
						t.Error("incorrect storage/reload outcome")
					}
					if tc.cause != nil && !errors.Is(err, tc.cause) {
						t.Error("safe transport marker lost")
					}
					wantMarker := tc.before || (tc.stop && tc.unknown) || tc.cause == marker
					if errors.Is(err, marker) != wantMarker {
						t.Error("incorrect caller cancellation/deadline classification")
					}
					if !tc.success && tc.status != 0 {
						var status *httpx.StatusError
						if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
							t.Error("sanitized HTTP status lost")
						}
					}
					if tc.unknown && (err == nil || !strings.Contains(err.Error(), "stored certificate may have changed")) {
						t.Error("missing recovery guidance")
					}
					switch tc.fault {
					case "tls":
						var trust *tls.CertificateVerificationError
						if !errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0 {
							t.Error("TLS type not sanitized")
						}
					case "authority":
						var trust x509.UnknownAuthorityError
						if !errors.As(err, &trust) || trust.Cert != nil {
							t.Error("unknown authority not sanitized")
						}
					case "hostname":
						var trust x509.HostnameError
						if !errors.As(err, &trust) || trust.Host != "" || trust.Certificate == nil || len(trust.Certificate.DNSNames) != 0 {
							t.Error("hostname type not sanitized")
						}
					case "invalid":
						var trust x509.CertificateInvalidError
						if !errors.As(err, &trust) || trust.Detail != "" || trust.Reason != x509.Expired {
							t.Error("invalid cert type not sanitized")
						}
					case "roots":
						var trust x509.SystemRootsError
						if !errors.As(err, &trust) || trust.Err != nil {
							t.Error("system roots not sanitized")
						}
					case "dns":
						var dns *net.DNSError
						if !errors.As(err, &dns) || dns.Name != "" || !dns.IsNotFound {
							t.Error("DNS marker not sanitized")
						}
					}
					assertWritePrivate(t, err)
					want := []string{"GET " + item, "GET " + versionPath}
					if !tc.before {
						want = append(want, method+" "+path)
					}
					if !slices.Equal(calls, want) {
						t.Error("unexpected mutation/replay sequence")
					}
				})
			})
		}
	}
}

func assertWritePrivate(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var raw *url.Error
	if errors.As(err, &raw) || strings.Contains(err.Error(), privateWrite) || strings.Contains(devmsg.Safe(err), privateWrite) || strings.Contains(err.Error(), fixturePass) || strings.Contains(err.Error(), "BEGIN PRIVATE KEY") {
		t.Fatal("error exposes request or response material")
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		assertWritePrivate(t, e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, cause := range e.Unwrap() {
			assertWritePrivate(t, cause)
		}
	}
}
