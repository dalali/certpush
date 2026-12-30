package portainer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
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
	"github.com/dalali/certpush/internal/httpx"
)

const privateReply = "synthetic-private-upload-material"

type interruptedReceipt struct{ err error }

func (r interruptedReceipt) Read([]byte) (int, error) { return 0, r.err }
func (r interruptedReceipt) Close() error             { return nil }

// Model HTTP/client errors around Portainer's documented PUT /ssl and
// HTTP 204 reply, not device response bodies or vendor software:
// https://api-docs.portainer.io/?edition=ce&version=2.39.0
func TestInstallWriteOutcome(t *testing.T) {
	for _, tc := range []struct {
		name           string
		status         int
		receipt        string
		declaredLength int64
		readErr        error
		transportErr   error
		cancel         bool
		unknown        bool
		wantCause      error
		wantExtra      error
		wantTrust      bool
	}{
		{name: "documented success", status: 204},
		{name: "explicit refusal", status: 400, receipt: privateReply, declaredLength: -1},
		{name: "authentication refusal", status: 401, receipt: privateReply, declaredLength: -1},
		{name: "permission refusal", status: 403, receipt: privateReply, declaredLength: -1},
		{name: "missing endpoint", status: 404, receipt: privateReply, declaredLength: -1},
		{name: "conflict refusal", status: 409, receipt: privateReply, declaredLength: -1},
		{name: "acknowledgement mismatch", status: 200, receipt: privateReply, declaredLength: -1, unknown: true},
		{name: "asynchronous reply", status: 202, unknown: true},
		{name: "redirect acknowledgement", status: 307, unknown: true},
		{name: "request timeout", status: 408, unknown: true},
		{name: "server failure", status: 500, receipt: privateReply, declaredLength: -1, unknown: true},
		{name: "bad gateway", status: 502, unknown: true},
		{name: "unavailable", status: 503, unknown: true},
		{name: "gateway timeout", status: 504, unknown: true},
		{name: "inconsistent no-content length", status: 204, declaredLength: 1, unknown: true},
		{name: "inconsistent no-content body", status: 204, receipt: privateReply, declaredLength: -1, unknown: true},
		{name: "interrupted no-content receipt", status: 204, declaredLength: -1, readErr: errors.Join(io.ErrUnexpectedEOF, errors.New(privateReply)), unknown: true, wantCause: io.ErrUnexpectedEOF},
		{name: "ambiguous transport", transportErr: errors.New(privateReply), unknown: true},
		{name: "timed out transport", transportErr: errors.Join(context.DeadlineExceeded, errors.New(privateReply)), unknown: true, wantCause: context.DeadlineExceeded},
		{name: "canceled dispatched transport", transportErr: errors.New(privateReply), cancel: true, unknown: true, wantCause: context.Canceled},
		{name: "joined drop and cancellation", transportErr: errors.Join(io.EOF, context.Canceled, errors.New(privateReply)), cancel: true, unknown: true, wantCause: context.Canceled, wantExtra: io.EOF},
		{name: "canceled ambiguous response", status: 503, cancel: true, unknown: true, wantCause: context.Canceled},
		{name: "TLS verification", transportErr: &tls.CertificateVerificationError{Err: errors.New(privateReply)}, wantTrust: true},
		{name: "caller canceled during TLS verification", transportErr: &tls.CertificateVerificationError{Err: errors.New(privateReply)}, cancel: true, wantCause: context.Canceled, wantTrust: true},
		{name: "joined TLS and caller markers", transportErr: errors.Join(&tls.CertificateVerificationError{Err: errors.New(privateReply)}, context.Canceled, context.DeadlineExceeded), wantCause: context.Canceled, wantExtra: context.DeadlineExceeded, wantTrust: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			c := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodPut || r.URL.Path != "/panel/api/ssl" ||
					r.Header.Get("X-API-Key") != fixtureToken || r.GetBody != nil {
					t.Error("unexpected upload or replayable request")
				}
				_ = r.Body.Close()
				if tc.cancel {
					cancel()
				}
				if tc.transportErr != nil {
					return nil, tc.transportErr
				}
				body := io.NopCloser(strings.NewReader(tc.receipt))
				if tc.readErr != nil {
					body = interruptedReceipt{tc.readErr}
				}
				return &http.Response{StatusCode: tc.status, Body: body, ContentLength: tc.declaredLength}, nil
			})}
			d, err := New(Config{BaseURL: "https://panel.example.test/panel", APIKey: fixtureToken, HTTPClient: c})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certificate("panel.example.test"))
			if calls != 1 {
				t.Fatal("expected exactly one dispatch")
			}
			wantSuccess := tc.status == 204 && !tc.unknown
			if (err == nil) != wantSuccess {
				t.Errorf("success mismatch for HTTP status %d", tc.status)
			}
			if errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Error("wrong upload disposition")
			}
			if err == nil {
				return
			}
			if tc.status != 0 {
				var got devmsg.HTTPStatuser
				if !errors.As(err, &got) || got.HTTPStatus() != tc.status {
					t.Error("missing exact HTTP status")
				}
				var se *httpx.StatusError
				if !errors.As(err, &se) || se.Body != "" {
					t.Error("status missing or retained unsafe body")
				}
			}
			if tc.wantExtra != nil && !errors.Is(err, tc.wantExtra) {
				t.Error("lost simultaneous safe transport cause")
			}
			if tc.wantCause != nil && !errors.Is(err, tc.wantCause) {
				t.Error("missing typed transport or caller cause")
			}
			var trust *tls.CertificateVerificationError
			if tc.wantTrust != errors.As(err, &trust) {
				t.Error("TLS verification cause mismatch")
			}
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				t.Error("raw request transport error retained")
			}
			assertPrivateOutcome(t, err)
		})
	}
}

func assertPrivateOutcome(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), privateReply) || strings.Contains(devmsg.Safe(err), privateReply) ||
		strings.Contains(err.Error(), fixtureToken) || strings.Contains(devmsg.Safe(err), fixtureToken) {
		t.Error("private material escaped through error tree")
	}
	switch inner := err.(type) {
	case interface{ Unwrap() []error }:
		for _, part := range inner.Unwrap() {
			assertPrivateOutcome(t, part)
		}
	case interface{ Unwrap() error }:
		assertPrivateOutcome(t, inner.Unwrap())
	}
}

func TestInstallPredispatchCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &http.Client{Transport: fixtureTransport(func(*http.Request) (*http.Response, error) {
		t.Error("canceled request dispatched")
		return nil, errors.New(privateReply)
	})}
	d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureToken, HTTPClient: c})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(ctx, certificate("panel.example.test"))
	if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal("expected definite predispatch cancellation")
	}
}

func TestInstallTrustAndNetworkCauseSanitization(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		want  error
		trust bool
	}{
		{name: "raw hostname", cause: x509.HostnameError{Certificate: &x509.Certificate{}, Host: privateReply}, trust: true},
		{name: "reset after dispatch", cause: errors.Join(syscall.ECONNRESET, errors.New(privateReply)), want: syscall.ECONNRESET},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureToken, HTTPClient: &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				_ = r.Body.Close()
				// The canceled context precludes a potentially long readback.
				if !tc.trust {
					cancel()
				}
				return nil, tc.cause
			})}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certificate("panel.example.test"))
			if errors.Is(err, certpush.ErrOutcomeUnknown) == tc.trust {
				t.Fatal("incorrect outcome")
			}
			var host x509.HostnameError
			if tc.trust != errors.As(err, &host) || (tc.trust && host.Host != "") {
				t.Error("hostname verification lost or unsafe")
			}
			if tc.want != nil && (!errors.Is(err, tc.want) || !errors.Is(err, context.Canceled)) {
				t.Error("lost network or cancellation cause")
			}
			assertPrivateOutcome(t, err)
		})
	}
}

func TestInstallStandardDialFailure(t *testing.T) {
	var calls int
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, &net.OpError{Op: "dial", Err: errors.Join(syscall.ECONNREFUSED, errors.New(privateReply))}
	}}
	defer tr.CloseIdleConnections()
	d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureToken, HTTPClient: &http.Client{Transport: tr}})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(t.Context(), certificate("panel.example.test"))
	if calls != 1 || !errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal("standard dial refusal was not preserved as predispatch")
	}
	assertPrivateOutcome(t, err)
}

func TestInstallAmbiguousHTTPDoesNotReplay(t *testing.T) {
	for _, status := range []int{400, 500, 502, 503, 504, 307} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("redirect replayed upload")
			}))
			defer target.Close()
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPut || r.URL.Path != "/api/ssl" || r.Header.Get("X-API-Key") != fixtureToken {
					t.Error("unexpected upload")
				}
				_, _ = io.Copy(io.Discard, r.Body)
				if status == http.StatusTemporaryRedirect {
					w.Header().Set("Location", target.URL)
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(privateReply))
			}))
			defer s.Close()
			d, err := New(Config{BaseURL: s.URL, APIKey: fixtureToken, HTTPClient: s.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certificate("panel.example.test"))
			var got devmsg.HTTPStatuser
			if calls.Load() != 1 || !errors.As(err, &got) || got.HTTPStatus() != status ||
				errors.Is(err, certpush.ErrOutcomeUnknown) != (status != 400) {
				t.Error("wrong HTTP outcome or upload replay")
			}
			assertPrivateOutcome(t, err)
		})
	}
}

type timedOutTransport struct{}

func (timedOutTransport) Error() string   { return privateReply }
func (timedOutTransport) Timeout() bool   { return true }
func (timedOutTransport) Temporary() bool { return false }

func TestInstallSafeConcreteCauses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cause   error
		check   func(error) bool
		unknown bool
	}{
		{name: "untrusted authority", cause: &x509.UnknownAuthorityError{Cert: &x509.Certificate{DNSNames: []string{privateReply}}}, check: func(err error) bool {
			var e x509.UnknownAuthorityError
			return errors.As(err, &e) && e.Cert == nil
		}},
		{name: "invalid certificate", cause: x509.CertificateInvalidError{Cert: &x509.Certificate{}, Reason: x509.Expired, Detail: privateReply}, check: func(err error) bool {
			var e x509.CertificateInvalidError
			return errors.As(err, &e) && e.Cert == nil && e.Reason == x509.Expired && e.Detail == ""
		}},
		{name: "system roots", cause: x509.SystemRootsError{Err: errors.New(privateReply)}, check: func(err error) bool {
			var e x509.SystemRootsError
			return errors.As(err, &e) && e.Err == nil
		}},
		{name: "critical extension", cause: x509.UnhandledCriticalExtension{}, check: func(err error) bool {
			var e x509.UnhandledCriticalExtension
			return errors.As(err, &e)
		}},
		{name: "constraint violation", cause: x509.ConstraintViolationError{}, check: func(err error) bool {
			var e x509.ConstraintViolationError
			return errors.As(err, &e)
		}},
		{name: "insecure algorithm", cause: x509.InsecureAlgorithmError(x509.MD5WithRSA), check: func(err error) bool {
			var e x509.InsecureAlgorithmError
			return errors.As(err, &e) && e == x509.InsecureAlgorithmError(x509.MD5WithRSA)
		}},
		{name: "unsupported algorithm", cause: x509.ErrUnsupportedAlgorithm, check: func(err error) bool {
			return errors.Is(err, x509.ErrUnsupportedAlgorithm)
		}},
		{name: "opaque custom DNS failure", cause: &net.DNSError{Err: privateReply, Name: privateReply, Server: privateReply, IsNotFound: true}, unknown: true, check: func(err error) bool {
			var e *net.DNSError
			return errors.As(err, &e) && e.IsNotFound && e.Name == "" && e.Server == ""
		}},
		{name: "opaque transport timeout", cause: timedOutTransport{}, unknown: true, check: func(err error) bool {
			return errors.Is(err, context.DeadlineExceeded)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureToken, HTTPClient: &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				_ = r.Body.Close()
				return nil, tc.cause
			})}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certificate("panel.example.test"))
			if !tc.check(err) || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Error("concrete cause or outcome was lost")
			}
			assertPrivateOutcome(t, err)
		})
	}
}

// Fire the cancel while the provider is classifying the already returned
// concrete dial error. Use a marker unrelated to net/http's own error
// processing so the transport does not race with context cancellation.
type cancelDuringCauseInspection struct {
	cancel context.CancelFunc
}

func (e cancelDuringCauseInspection) Error() string { return privateReply }
func (e cancelDuringCauseInspection) Unwrap() error { return syscall.ECONNREFUSED }
func (e cancelDuringCauseInspection) Is(target error) bool {
	if target == syscall.ECONNABORTED {
		e.cancel()
	}
	return false
}

func TestInstallCanceledStandardDialFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls int
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, &net.OpError{Op: "dial", Err: cancelDuringCauseInspection{cancel: cancel}}
	}}
	defer tr.CloseIdleConnections()
	d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureToken, HTTPClient: &http.Client{Transport: tr}})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(ctx, certificate("panel.example.test"))
	if ctx.Err() != context.Canceled || calls != 1 ||
		!errors.Is(err, syscall.ECONNREFUSED) || !errors.Is(err, context.Canceled) ||
		errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal("proven predispatch dial refusal must retain both caller cancellation and safe failure")
	}
	assertPrivateOutcome(t, err)
}
