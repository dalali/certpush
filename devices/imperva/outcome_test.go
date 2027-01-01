package imperva

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// The fixture uses only synthetic JSON receipts for the documented custom
// certificate upload, with no WAF account or live service.
// https://registry.terraform.io/providers/imperva/incapsula/latest/docs/resources/custom_certificate
func TestImpervaUploadOutcomes(t *testing.T) {
	cfg := config()
	leaf, key := testcert.SelfSigned(cfg.Host)
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, tc := range []struct {
		name, body       string
		status           int
		length           int64
		unknown, success bool
	}{
		{"accepted", `{"res":0}`, 200, 0, false, true},
		{"explicit rejection", `{"res":2,"error":"fixture-private"}`, 200, 0, false, false},
		{"ambiguous success error", `{"res":0,"error":"fixture-private"}`, 200, 0, true, false},
		{"duplicate result", `{"res":2,"res":0}`, 200, 0, true, false},
		{"case conflict", `{"Res":2,"res":0}`, 200, 0, true, false},
		{"duplicate error", `{"res":0,"error":"fixture-private","Error":null}`, 200, 0, true, false},
		{"null result", `{"res":null}`, 200, 0, true, false},
		{"string result", `{"res":"0"}`, 200, 0, true, false},
		{"trailing object", `{"res":0}{}`, 200, 0, true, false},
		{"wrong root", `[{"res":0}]`, 200, 0, true, false},
		{"empty response", "", 200, 0, true, false},
		{"incomplete declared body", `{"res":0}`, 200, 64, true, false},
		{"HTTP 307", "fixture-private", 307, 0, true, false},
		{"HTTP 408", "fixture-private", 408, 0, true, false},
		{"HTTP 429", "fixture-private", 429, 0, true, false},
		{"HTTP 400", "fixture-private", 400, 0, false, false},
		{"HTTP 403 positive contradiction", `{"res":0}`, 403, 0, true, false},
		{"HTTP 502 explicit nonzero", `{"res":2}`, 502, 0, true, false},
		{"HTTP 500", "fixture-private", 500, 0, true, false},
		{"HTTP 204", "", 204, 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			d.client.Transport = uploadBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				n++
				defer r.Body.Close()
				if r.GetBody != nil {
					t.Error("upload is replayable")
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), ContentLength: tc.length, Header: http.Header{}}, nil
			})
			err = d.Install(t.Context(), cert)
			if n != 1 || (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || err != nil && (strings.Contains(err.Error(), "fixture-private") || strings.Contains(err.Error(), cfg.APIKey)) {
				t.Fatalf("unexpected outcome %v after %d requests", err, n)
			}
			if tc.status != 200 {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
					t.Fatal("HTTP cause was lost or unsanitized")
				}
			}
		})
	}
}

func TestImpervaCancellationAndTransportCause(t *testing.T) {
	cfg := config()
	leaf, key := testcert.SelfSigned(cfg.Host)
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, pre := range []bool{false, true} {
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		cause := errors.New("fixture-private-detail")
		d.client.Transport = uploadBoundaryTransport(func(r *http.Request) (*http.Response, error) { calls++; defer r.Body.Close(); return nil, cause })
		if pre {
			cancel()
		}
		err = d.Install(ctx, cert)
		cancel()
		if pre {
			if calls != 0 || !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("pre-dispatch cancellation: %v, %d requests", err, calls)
			}
		} else if calls != 1 || !errors.Is(err, cause) || !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), cause.Error()) {
			t.Fatalf("transport loss: %v, %d requests", err, calls)
		}
	}
}

func TestImpervaCallerRedirectCannotReplay(t *testing.T) {
	cfg := config()
	leaf, key := testcert.SelfSigned(cfg.Host)
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	d.client.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	d.client.Transport = uploadBoundaryTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		defer r.Body.Close()
		h := http.Header{}
		h.Set("Location", "https://fixture.example.test/redirect")
		return &http.Response{StatusCode: 307, Header: h, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if calls != 1 || err == nil || !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("redirect disposition: %v, %d requests", err, calls)
	}
}
