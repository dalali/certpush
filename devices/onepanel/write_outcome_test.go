package onepanel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
)

type outcomeRoundTripper func(*http.Request) (*http.Response, error)

func (f outcomeRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type interruptedReply struct {
	sent bool
	err  error
}

func (r *interruptedReply) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		return copy(p, "{"), nil
	}
	return 0, r.err
}
func (*interruptedReply) Close() error { return nil }

func mutationReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

func assertSafeMutationError(t *testing.T, err error) {
	t.Helper()
	for _, secret := range []string{"fixture-signing-key", "fixture-private-key", "fixture-raw-error", "fixture-raw-host", "fixture-path"} {
		if strings.Contains(err.Error(), secret) || strings.Contains(devmsg.Safe(err), secret) {
			t.Error("unsafe response or transport details in error")
		}
	}
	var rawURL *url.Error
	if errors.As(err, &rawURL) {
		t.Error("retained raw request error")
	}
}

func TestInstallMutationResponseOutcome(t *testing.T) {
	const secret = "fixture-private-key"
	for _, tc := range []struct {
		name        string
		status      int
		body        string
		reply       func() *http.Response
		ok, unknown bool
		code        string
		marker      error
	}{
		{name: "complete success", status: 200, body: `{"code":200,"message":"fixture-private-key"}`, ok: true},
		{name: "created complete success", status: 201, body: `{"code":200}`, ok: true},
		{name: "case-fold code", status: 200, body: `{"Code":200}`, ok: true},
		{name: "duplicate unrelated fields", status: 200, body: `{"code":200,"message":"a","message":"fixture-private-key"}`, ok: true},
		{name: "explicit forbidden", status: 403, body: secret},
		{name: "explicit validation refusal", status: 400, body: secret},
		{name: "explicit conflict", status: 409, body: secret},
		{name: "rate limit", status: 429, body: secret},
		{name: "HTTP timeout", status: 408, body: secret, unknown: true},
		{name: "bad gateway", status: 502, body: secret, unknown: true},
		{name: "service unavailable", status: 503, body: secret, unknown: true},
		{name: "server error", status: 500, body: secret, unknown: true},
		{name: "redirect", status: 307, body: secret, unknown: true},
		{name: "accepted asynchronous", status: 202, body: `{"code":200}`, unknown: true},
		{name: "unexpected success", status: 206, body: `{"code":200}`, unknown: true},
		{name: "empty no content", status: 204, body: "", unknown: true},
		{name: "API client refusal", status: 200, body: `{"code":400,"message":"fixture-private-key"}`, code: "400"},
		{name: "API forbidden", status: 200, body: `{"code":403}`, code: "403"},
		{name: "contradictory created refusal", status: 201, body: `{"code":400}`, code: "400", unknown: true},
		{name: "API timeout", status: 200, body: `{"code":408}`, code: "408", unknown: true},
		{name: "API server error", status: 200, body: `{"code":500,"message":"fixture-private-key"}`, code: "500", unknown: true},
		{name: "API gateway", status: 200, body: `{"code":504}`, code: "504", unknown: true},
		{name: "API unexpected 2xx", status: 200, body: `{"code":202}`, code: "202", unknown: true},
		{name: "API redirect", status: 200, body: `{"code":302}`, code: "302", unknown: true},
		{name: "truncated JSON", status: 200, body: `{"code":200,"message":"fixture-private-key"`, unknown: true},
		{name: "missing code", status: 200, body: `{"message":"fixture-private-key"}`, unknown: true},
		{name: "null code", status: 200, body: `{"code":null}`, unknown: true},
		{name: "invalid code", status: 200, body: `{"code":999}`, unknown: true},
		{name: "noninteger code", status: 200, body: `{"code":200.0}`, unknown: true},
		{name: "quoted code", status: 200, body: `{"code":"200"}`, unknown: true},
		{name: "duplicate code", status: 200, body: `{"code":400,"code":200}`, unknown: true},
		{name: "duplicate same code", status: 200, body: `{"code":200,"code":200}`, unknown: true},
		{name: "duplicate casefold code", status: 200, body: `{"code":200,"CODE":400}`, unknown: true},
		{name: "duplicate escaped code", status: 200, body: `{"code":200,"\u0063ode":400}`, unknown: true},
		{name: "trailing object", status: 200, body: `{"code":200} {}`, unknown: true},
		{name: "array", status: 200, body: `[{"code":200}]`, unknown: true},
		{name: "oversize", status: 200, body: `{"code":200,"data":"` + strings.Repeat("x", (1<<20)) + `"}`, unknown: true},
		{name: "inconsistent length", status: 200, unknown: true, reply: func() *http.Response {
			resp := mutationReply(200, `{"code":200}`)
			resp.ContentLength++
			return resp
		}},
		{name: "read interrupted", status: 200, unknown: true, marker: io.ErrUnexpectedEOF, reply: func() *http.Response {
			resp := mutationReply(200, "")
			resp.Body = &interruptedReply{err: fmt.Errorf("fixture-private-key: %w", io.ErrUnexpectedEOF)}
			resp.ContentLength = -1
			return resp
		}},
		{name: "read cancellation", status: 200, unknown: true, marker: context.Canceled, reply: func() *http.Response {
			resp := mutationReply(200, "")
			resp.Body = &interruptedReply{err: fmt.Errorf("fixture-private-key: %w", context.Canceled)}
			resp.ContentLength = -1
			return resp
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gets, posts int
			client := &http.Client{Transport: outcomeRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodGet {
					gets++
					return mutationReply(200, currentHTTPS), nil
				}
				if req.Method != http.MethodPost {
					t.Fatal("unexpected request method")
				}
				posts++
				if tc.reply != nil {
					return tc.reply(), nil
				}
				return mutationReply(tc.status, tc.body), nil
			})}
			d, err := New(Config{BaseURL: "https://panel.example.test/fixture-path", APIKey: fixtureKey, WebsiteID: 37, VerifyAddr: "site.example.test:443", HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), fixturePEM())
			if gets != 1 || posts != 1 {
				t.Fatalf("requests GET=%d POST=%d", gets, posts)
			}
			if tc.ok {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("mutation error expected")
			}
			if errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Errorf("unknown mismatch: %v", err)
			}
			var status devmsg.HTTPStatuser
			if !errors.As(err, &status) || status.HTTPStatus() != tc.status {
				t.Errorf("missing HTTP status %d: %v", tc.status, err)
			}
			if tc.code != "" {
				var code devmsg.VendorCoder
				if !errors.As(err, &code) || code.VendorCode() != tc.code {
					t.Errorf("missing API code: %v", err)
				}
			}
			if tc.marker != nil && !errors.Is(err, tc.marker) {
				t.Errorf("lost safe marker %v: %v", tc.marker, err)
			}
			assertSafeMutationError(t, err)
		})
	}
}

func TestInstallMutationTransportOutcome(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
		cancel  bool
		unknown bool
		markers []error
		trust   bool
		dns     bool
	}{
		{name: "opaque error", failure: errors.New("fixture-raw-error"), unknown: true},
		{name: "drop", failure: fmt.Errorf("fixture-raw-error: %w", io.EOF), unknown: true, markers: []error{io.EOF}},
		{name: "reset", failure: fmt.Errorf("fixture-raw-error: %w", syscall.ECONNRESET), unknown: true, markers: []error{syscall.ECONNRESET}},
		{name: "joined markers", failure: errors.Join(io.EOF, context.Canceled, context.DeadlineExceeded, errors.New("fixture-raw-error")), unknown: true, markers: []error{io.EOF, context.Canceled, context.DeadlineExceeded}},
		{name: "caller canceled during write", failure: errors.New("fixture-raw-error"), cancel: true, unknown: true, markers: []error{context.Canceled}},
		{name: "caller deadline", failure: context.DeadlineExceeded, unknown: true, markers: []error{context.DeadlineExceeded}},
		{name: "opaque refused", failure: syscall.ECONNREFUSED, unknown: true, markers: []error{syscall.ECONNREFUSED}},
		{name: "opaque DNS failure", failure: &net.DNSError{Err: "fixture-raw-error", Name: "fixture-raw-host", IsNotFound: true}, unknown: true, dns: true},
		{name: "trust", failure: &tls.CertificateVerificationError{Err: errors.New("fixture-raw-error")}, trust: true},
		{name: "trust plus caller cancel", failure: &tls.CertificateVerificationError{Err: errors.New("fixture-raw-error")}, cancel: true, trust: true, markers: []error{context.Canceled}},
		{name: "trust and joined source", failure: errors.Join(&tls.CertificateVerificationError{Err: errors.New("fixture-raw-error")}, context.Canceled, context.DeadlineExceeded), trust: true, markers: []error{context.Canceled, context.DeadlineExceeded}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var gets, posts int
			d, err := New(Config{BaseURL: "https://panel.example.test/fixture-path", APIKey: fixtureKey, WebsiteID: 37, VerifyAddr: "site.example.test:443", HTTPClient: &http.Client{Transport: outcomeRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodGet {
					gets++
					return mutationReply(200, currentHTTPS), nil
				}
				posts++
				if tc.cancel {
					cancel()
				}
				return nil, tc.failure
			})}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, fixturePEM())
			if err == nil || posts != 1 || gets != 1 {
				t.Fatalf("expected one failed mutation: %v", err)
			}
			if errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Errorf("unknown mismatch: %v", err)
			}
			for _, marker := range tc.markers {
				if !errors.Is(err, marker) {
					t.Errorf("lost marker %v: %v", marker, err)
				}
			}
			if tc.trust {
				var trust *tls.CertificateVerificationError
				if !errors.As(err, &trust) {
					t.Error("lost trust type")
				}
			}
			if tc.dns {
				var dns *net.DNSError
				if !errors.As(err, &dns) || !dns.IsNotFound || dns.Name != "" {
					t.Error("lost safe DNS type")
				}
			}
			assertSafeMutationError(t, err)
		})
	}
}

func TestInstallCancellationBeforeDispatchAfterRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var posts atomic.Int32
	d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureKey, WebsiteID: 37, VerifyAddr: "site.example.test:443", HTTPClient: &http.Client{Transport: outcomeRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			resp := mutationReply(200, currentHTTPS)
			cancel()
			return resp, nil
		}
		posts.Add(1)
		return mutationReply(200, `{"code":200}`), nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(ctx, fixturePEM())
	if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) || posts.Load() != 0 {
		t.Fatalf("expected predispatch cancellation: %v, posts=%d", err, posts.Load())
	}
}

func TestInstallMutationRealRedirectAndDrop(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		t.Run(fmt.Sprintf("redirect=%v", redirect), func(t *testing.T) {
			var posts, other atomic.Int32
			d := fakeDevice(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					if r.URL.Path != "/api/v2/websites/37/https" {
						other.Add(1)
						return
					}
					fmt.Fprint(w, currentHTTPS)
					return
				}
				if r.URL.Path != "/api/v2/websites/37/https" {
					other.Add(1)
					return
				}
				posts.Add(1)
				// Consume the request before the interrupted acknowledgement.
				io.Copy(io.Discard, r.Body)
				if redirect {
					http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
					return
				}
				conn, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error("fixture hijack failed")
					return
				}
				conn.Close()
			})
			err := d.Install(context.Background(), fixturePEM())
			if err == nil || !errors.Is(err, certpush.ErrOutcomeUnknown) || posts.Load() != 1 || other.Load() != 0 {
				t.Fatalf("mutation should remain unknown after one dispatch: %v", err)
			}
			if redirect {
				var h devmsg.HTTPStatuser
				if !errors.As(err, &h) || h.HTTPStatus() != 307 {
					t.Error("missing redirect status")
				}
			}
		})
	}
}

func TestInstallMutationStandardDialFailure(t *testing.T) {
	for _, stop := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel=%v", stop), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			// Real GET and real standard transport; close the GET connection so
			// the subsequent POST must attempt a new connection.
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Connection", "close")
				fmt.Fprint(w, currentHTTPS)
			}))
			defer server.Close()
			client := server.Client()
			transport := client.Transport.(*http.Transport).Clone()
			defer transport.CloseIdleConnections()
			rawDial := transport.DialContext
			var dials atomic.Int32
			transport.DialContext = func(c context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return rawDial(c, network, addr)
				}
				if stop {
					cancel()
				}
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
			}
			d, err := New(Config{BaseURL: server.URL, APIKey: fixtureKey, WebsiteID: 37, VerifyAddr: "site.example.test:443", HTTPClient: &http.Client{Transport: transport}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, fixturePEM())
			if err == nil || dials.Load() != 2 {
				t.Fatalf("expected dial failure: %v, dials=%d", err, dials.Load())
			}
			if !stop {
				if !errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, certpush.ErrOutcomeUnknown) {
					t.Errorf("proven predispatch refusal lost: %v", err)
				}
				return
			}
			// net/http may prefer the caller's context cancellation to the dial
			// result. Only when the dial failure survived is predispatch proven.
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("missing caller stop: %v", err)
			}
			if errors.Is(err, syscall.ECONNREFUSED) && errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Error("proven dial failure marked uncertain")
			}
		})
	}
}

func TestInstallMutationNoReplayBody(t *testing.T) {
	d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureKey, WebsiteID: 37, VerifyAddr: "site.example.test:443", HTTPClient: &http.Client{Transport: outcomeRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return mutationReply(200, currentHTTPS), nil
		}
		if req.GetBody != nil {
			t.Error("mutation supplies replay body")
		}
		return mutationReply(200, `{"code":200}`), nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), fixturePEM()); err != nil {
		t.Fatal(err)
	}
}

func TestInstallDirectX509TrustFailure(t *testing.T) {
	d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureKey, WebsiteID: 37, VerifyAddr: "site.example.test:443", HTTPClient: &http.Client{Transport: outcomeRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return mutationReply(200, currentHTTPS), nil
		}
		return nil, x509.HostnameError{Certificate: &x509.Certificate{}, Host: "fixture-raw-host"}
	})}})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), fixturePEM())
	var trust x509.HostnameError
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.As(err, &trust) || trust.Host != "" {
		t.Fatalf("expected sanitized trust error: %v", err)
	}
	assertSafeMutationError(t, err)
}
