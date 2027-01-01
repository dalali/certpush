package ome

import (
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

func TestOMEUploadReceiptsAndPendingGuard(t *testing.T) {
	for _, tc := range []struct {
		name, body                string
		status                    int
		partial, unknown, success bool
	}{
		{"200 accepted", "", 200, false, false, true},
		{"204 accepted", "", 204, false, false, true},
		{"redirect", "fixture-private", 307, false, true, false},
		{"request timeout", "fixture-private", 408, false, true, false},
		{"rate limit", "fixture-private", 429, false, true, false},
		{"explicit refusal", "fixture-private", 403, false, false, false},
		{"server failure", "fixture-private", 502, false, true, false},
		{"unexpected success", "", 202, false, true, false},
		{"cut 200 answer", `{}`, 200, true, true, false},
		{"oversized", strings.Repeat(" ", maxPEM+1), 200, false, true, false},
		{"malformed JSON", `{"error":`, 200, false, true, false},
		{"contradictory error", `{"error":"fixture-private"}`, 200, false, true, false},
		{"duplicate receipt keys", `{"error":"fixture-private","Error":null}`, 200, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeOME{}
			d := device(t, f.server(t))
			csr, err := d.GenerateCSR(t.Context(), request())
			if err != nil {
				t.Fatal(err)
			}
			cert := signed(t, csr, nil)
			calls := 0
			d.client.Transport = uploadTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				defer r.Body.Close()
				if r.GetBody != nil {
					t.Error("upload is replayable")
				}
				body := io.Reader(strings.NewReader(tc.body))
				if tc.partial {
					body = io.MultiReader(body, iotest.ErrReader(io.ErrUnexpectedEOF))
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(body)}, nil
			})
			err = d.ImportSigned(t.Context(), cert)
			if calls != 1 || (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || err != nil && strings.Contains(err.Error(), "fixture-private") {
				t.Fatalf("wrong outcome: %v, calls %d", err, calls)
			}
			if tc.status != 200 && tc.status != 204 {
				var se *httpx.StatusError
				if !errors.As(err, &se) || se.Code != tc.status || se.Body != "" {
					t.Fatal("typed HTTP cause lost or raw body exposed")
				}
			}
			if tc.unknown {
				if err = d.ImportSigned(t.Context(), cert); err == nil || calls != 1 {
					t.Fatal("uncertain upload allowed reuse of pending CSR")
				}
			}
		})
	}
}

func TestOMEPartialDispatchCanceledUpload(t *testing.T) {
	f := &fakeOME{}
	d := device(t, f.server(t))
	csr, err := d.GenerateCSR(t.Context(), request())
	if err != nil {
		t.Fatal(err)
	}
	cert := signed(t, csr, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := 0
	d.client.Transport = uploadTransport(func(r *http.Request) (*http.Response, error) {
		n++
		defer r.Body.Close()
		httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
		cancel()
		return nil, r.Context().Err()
	})
	err = d.ImportSigned(ctx, cert)
	if n != 1 || !errors.Is(err, context.Canceled) || !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("lost cancellation or outcome: %v, %d requests", err, n)
	}
	if err = d.ImportSigned(t.Context(), cert); err == nil || n != 1 {
		t.Fatal("pending CSR reused after uncertain upload")
	}
}

func TestOMERejectsUnrecognizedSANAndAmbiguousCSRJSON(t *testing.T) {
	dns, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("fixture.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	other, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{42, 3}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		names []byte
		want  bool
	}{{dns, true}, {other, false}, {append(append([]byte{}, dns...), other...), false}} {
		seq, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: tc.names})
		if err != nil {
			t.Fatal(err)
		}
		if got := supportedSANs([]pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: seq}}); got != tc.want {
			t.Fatalf("SAN support=%v, want %v", got, tc.want)
		}
	}
	for _, receipt := range []string{
		`{"CertificateData":"fixture","certificatedata":"fixture"}`,
		`{"CertificateData":"fixture","Error":"fixture-private"}`,
	} {
		if csrPEM([]byte(receipt)) != nil {
			t.Fatal("contradictory CSR envelope accepted")
		}
	}
}

func TestOMETraceLessCSRTransportDoesNotReplay(t *testing.T) {
	for _, cause := range []error{io.ErrUnexpectedEOF, errors.New("fixture-private")} {
		d := device(t, (&fakeOME{}).server(t))
		csr, err := d.GenerateCSR(t.Context(), request())
		if err != nil {
			t.Fatal(err)
		}
		cert := signed(t, csr, nil)
		calls := 0
		d.client.Transport = uploadTransport(func(r *http.Request) (*http.Response, error) { calls++; defer r.Body.Close(); return nil, cause })
		newCSR, err := d.GenerateCSR(t.Context(), request())
		if calls != 1 || len(newCSR) != 0 || !errors.Is(err, cause) || !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), "fixture-private") {
			t.Fatalf("trace-less CSR: %v, %d calls", err, calls)
		}
		if err = d.ImportSigned(t.Context(), cert); err == nil || calls != 1 {
			t.Fatal("older CSR reused after uncertain dispatch")
		}
	}
}

func TestOMEJSONIndicatedUploadMustHaveConsistentObject(t *testing.T) {
	for _, tc := range []struct {
		body, contentType string
		status            int
	}{
		{`[{"error":"fixture-private"}]`, "application/json", 200},
		{"[truncated", "application/json", 200},
		{"null", "application/json", 200},
		{"not JSON", "application/problem+json", 200},
		{" ", "application/json", 200},
		{`[{"error":"fixture-private"}]`, "", 200},
		{" ", "", 204},
	} {
		d := device(t, (&fakeOME{}).server(t))
		csr, err := d.GenerateCSR(t.Context(), request())
		if err != nil {
			t.Fatal(err)
		}
		cert := signed(t, csr, nil)
		calls := 0
		d.client.Transport = uploadTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			defer r.Body.Close()
			h := http.Header{}
			if tc.contentType != "" {
				h.Set("Content-Type", tc.contentType)
			}
			return &http.Response{StatusCode: tc.status, Header: h, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})
		err = d.ImportSigned(t.Context(), cert)
		if calls != 1 || !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), "fixture-private") {
			t.Fatalf("receipt not rejected: %v, %d calls", err, calls)
		}
		if err = d.ImportSigned(t.Context(), cert); err == nil || calls != 1 {
			t.Fatal("uncertain receipt allowed pending CSR reuse")
		}
	}
}

func TestOMEAmbiguousHTTPCSRDoesNotReplay(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusRequestTimeout, http.StatusTooManyRequests} {
		d := device(t, (&fakeOME{}).server(t))
		csr, err := d.GenerateCSR(t.Context(), request())
		if err != nil {
			t.Fatal(err)
		}
		cert := signed(t, csr, nil)
		calls := 0
		d.client.Transport = uploadTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			defer r.Body.Close()
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("fixture-private"))}, nil
		})
		next, err := d.GenerateCSR(t.Context(), request())
		var se *httpx.StatusError
		if calls != 1 || len(next) != 0 || !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.As(err, &se) || se.Code != status || se.Body != "" || strings.Contains(err.Error(), "fixture-private") {
			t.Fatalf("ambiguous CSR: HTTP %d, %v, %d calls", status, err, calls)
		}
		if err := d.ImportSigned(t.Context(), cert); err == nil || calls != 1 {
			t.Fatal("older CSR reused after an uncertain generation")
		}
	}
}
