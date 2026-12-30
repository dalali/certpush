package apisix

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

type outcomeBody struct {
	io.Reader
	closed bool
	reads  int
}

func (b *outcomeBody) Read(p []byte) (int, error) {
	b.reads++
	return b.Reader.Read(p)
}
func (b *outcomeBody) Close() error { b.closed = true; return nil }

type interruptedReply struct{ err error }

func (b interruptedReply) Read([]byte) (int, error) { return 0, b.err }

// The Admin SSL resource PUT may return the stored object, containing
// private material. HTTP alone confirms a complete synchronous PUT; the
// body is not a separate device result contract.
// https://apisix.apache.org/docs/apisix/admin-api/#ssl
// https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.4
func TestAPISIXInstallOutcome(t *testing.T) {
	leaf, inter, key := testcert.Issued(false, "API.Example.Test.", "api.example.test", "*.Example.Test")
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
	const apiKey = "fixture-admin-key"
	const secret = "synthetic-private-response"
	const endpoint = "https://fixture.example.test/custom/apisix/admin/ssls/fixture"
	for _, tc := range []struct {
		name, fault                          string
		status                               int
		unknown, canceled, deadline, success bool
	}{
		{name: "complete update", status: 200, success: true},
		{name: "complete create", status: 201, success: true},
		{name: "empty update", status: 204, success: true},
		{name: "buffered success after cancellation", status: 200, fault: "cancel", success: true},
		{name: "accepted asynchronously", status: 202, unknown: true},
		{name: "non-authoritative", status: 203, unknown: true},
		{name: "partial content", status: 206, unknown: true},
		{name: "see other", status: 303, unknown: true},
		{name: "temporary redirect", status: 307, unknown: true},
		{name: "permanent redirect", status: 308, unknown: true},
		{name: "validation refusal", status: 400},
		{name: "authentication refusal", status: 401},
		{name: "permission refusal", status: 403},
		{name: "conflict refusal", status: 409},
		{name: "buffered refusal after cancellation", status: 400, fault: "cancel"},
		{name: "request timeout", status: 408, unknown: true},
		{name: "server failure", status: 500, unknown: true},
		{name: "gateway failure", status: 502, unknown: true},
		{name: "service unavailable", status: 503, unknown: true},
		{name: "gateway timeout", status: 504, unknown: true},
		{name: "buffered ambiguous cancellation", status: 503, fault: "cancel", unknown: true, canceled: true},
		{name: "lost response", fault: "transport", unknown: true},
		{name: "transport timeout", fault: "timeout", unknown: true, deadline: true},
		{name: "transport canceled", fault: "cancel transport", unknown: true, canceled: true},
		{name: "pre-dispatch canceled", fault: "pre-cancel", canceled: true},
		{name: "pre-dispatch trust failure", fault: "trust"},
		{name: "direct hostname trust failure", fault: "hostname"},
		{name: "truncated body", status: 200, fault: "truncated", unknown: true},
		{name: "framing length mismatch", status: 201, fault: "short body", unknown: true},
		{name: "oversized body", status: 201, fault: "oversize", unknown: true},
		{name: "body exactly at limit", status: 201, fault: "limit", success: true},
		{name: "oversized buffered canceled", status: 200, fault: "cancel oversize", unknown: true, canceled: true},
		{name: "canceled body read", status: 200, fault: "cancel body", unknown: true, canceled: true},
		{name: "invalid no-content payload", status: 204, fault: "nonempty", unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.fault == "pre-cancel" {
				cancel()
			}
			calls := 0
			var responseBody *outcomeBody
			redirects := 0
			client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { redirects++; return nil }}
			client.Transport = coverageTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != endpoint || r.Method != http.MethodPut || r.Header.Get("X-API-KEY") != apiKey || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
					t.Fatal("SSL request changed")
				}
				if r.GetBody != nil {
					t.Error("PUT body can be replayed")
				}
				var got sslResource
				if json.NewDecoder(r.Body).Decode(&got) != nil || got.Cert != string(cert.FullChain()) || got.Key != string(cert.KeyPEM) || !reflect.DeepEqual(got.SNIs, []string{"api.example.test", "*.example.test"}) {
					t.Fatal("SSL payload changed")
				}
				_ = r.Body.Close()
				switch tc.fault {
				case "transport":
					return nil, fmt.Errorf("%s: %w", secret, io.ErrUnexpectedEOF)
				case "timeout":
					return nil, fmt.Errorf("%s: %w", secret, context.DeadlineExceeded)
				case "cancel transport":
					cancel()
					return nil, fmt.Errorf("%s: %w", secret, context.Canceled)
				case "trust":
					return nil, &tls.CertificateVerificationError{Err: errors.New(secret), UnverifiedCertificates: []*x509.Certificate{{DNSNames: []string{secret}}}}
				case "hostname":
					return nil, &x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{secret}}, Host: secret}
				}
				if strings.HasPrefix(tc.fault, "cancel") {
					cancel()
				}
				payload := secret + apiKey + string(cert.KeyPEM)
				if tc.status == 204 && tc.fault != "nonempty" {
					payload = ""
				}
				var reader io.Reader = strings.NewReader(payload)
				length := int64(len(payload))
				switch tc.fault {
				case "truncated":
					reader = io.MultiReader(reader, interruptedReply{fmt.Errorf("%s: %w", secret, io.ErrUnexpectedEOF)})
				case "short body":
					length++
				case "limit":
					reader = strings.NewReader(strings.Repeat("x", 8<<20))
					length = 8 << 20
				case "oversize", "cancel oversize":
					reader = strings.NewReader(strings.Repeat("x", 8<<20+1))
					length = -1
				case "cancel body":
					reader = interruptedReply{fmt.Errorf("%s: %w", secret, context.Canceled)}
					length = -1
				}
				responseBody = &outcomeBody{Reader: reader}
				res := &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: responseBody, ContentLength: length}
				if tc.status >= 300 && tc.status < 400 {
					res.Header.Set("Location", "https://other.example.test/private")
				}
				return res, nil
			})
			d, err := New(Config{BaseURL: "https://fixture.example.test/custom", APIKey: apiKey, SSLID: "fixture", VerifyAddr: "gateway.example.test:443", HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, cert)
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.Canceled) != tc.canceled || errors.Is(err, context.DeadlineExceeded) != tc.deadline {
				t.Fatalf("unexpected outcome: %v", err)
			}
			wantCalls := 1
			if tc.fault == "pre-cancel" {
				wantCalls = 0
			}
			if calls != wantCalls || redirects != 0 {
				t.Fatal("unexpected retry, redirect or pre-dispatch write")
			}
			if client.CheckRedirect(nil, nil) != nil || redirects != 1 {
				t.Fatal("caller redirect policy was modified")
			}
			if tc.status != 0 && !tc.success {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
					t.Fatal("missing safe HTTP status")
				}
			}
			if responseBody != nil && !responseBody.closed {
				t.Fatal("response not closed")
			}
			if tc.status >= 300 && responseBody != nil && responseBody.reads != 0 {
				t.Fatal("unnecessary response-body read")
			}
			if tc.fault == "trust" {
				var trust *tls.CertificateVerificationError
				if !errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0 || strings.Contains(trust.Error(), secret) {
					t.Fatal("unsafe trust error")
				}
			}
			if tc.fault == "hostname" {
				var trust x509.HostnameError
				if !errors.As(err, &trust) || strings.Contains(trust.Error(), secret) {
					t.Fatal("unsafe hostname error")
				}
			}
			var rawURL *url.Error
			if errors.As(err, &rawURL) || err != nil && (strings.Contains(err.Error(), apiKey) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), endpoint)) {
				t.Fatal("request or response detail escaped")
			}
		})
	}
}
