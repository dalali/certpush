package datapower

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// Each POST really reaches the synthetic controller and succeeds, then its
// reply is replaced with a failure. The attempted dependency might exist
// even on a seemingly definite error; no subsequent mutation is safe.
func TestDataPowerAppliedStageErrorRetainsDependencies(t *testing.T) {
	for _, stage := range []struct {
		name   string
		number int
	}{
		{"key file", 1}, {"key object", 2}, {"leaf file", 3}, {"leaf object", 4},
		{"intermediate file", 5}, {"intermediate object", 6}, {"identification credentials", 7},
	} {
		for _, mode := range []string{"HTTP 400", "lost reply"} {
			t.Run(stage.name+"/"+mode, func(t *testing.T) {
				var log strings.Builder
				e := devtest.Start(t, "datapower", fakedev.Options{Log: &log})
				defer e.Close()
				d := fromEnv(t).(*Device)
				base := d.client.Transport
				posts := 0
				var name, kind, path string
				d.client.Transport = outcomeTransport(func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodPost {
						return base.RoundTrip(r)
					}
					posts++
					if posts != stage.number {
						return base.RoundTrip(r)
					}
					b, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					r.Body.Close()
					r.Body = io.NopCloser(bytes.NewReader(b))
					var body reply
					if json.Unmarshal(b, &body) != nil {
						t.Fatal("invalid synthetic stage request")
					}
					path = r.URL.Path
					if path == filePath {
						kind = "file"
					} else {
						kind = strings.TrimPrefix(path, configBase)
					}
					name = text(component(body[kind])["name"])
					if name == "" {
						t.Fatal("missing synthetic resource name")
					}
					resp, err := base.RoundTrip(r)
					if err != nil {
						return resp, err
					}
					if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
						resp.Body.Close()
						t.Fatalf("synthetic create failed before fault, status %d", resp.StatusCode)
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if mode == "lost reply" {
						return nil, fmt.Errorf("fixture-private-detail: %w", io.ErrUnexpectedEOF)
					}
					return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("fixture-private-detail"))}, nil
				})
				leaf, chain, key := testcert.Make(testcert.Shape{Names: []string{devtest.Domain, "localhost"}, Intermediates: 1})
				err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key})
				if posts != stage.number || strings.Contains(log.String(), "DELETE ") ||
					strings.Contains(log.String(), "PUT ") || strings.Contains(log.String(), "SaveConfig") {
					t.Fatal("unconfirmed creation allowed deletion, replay, activation or persistence")
				}
				if !errors.Is(err, certpush.ErrOutcomeUnknown) || name == "" ||
					!strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "retain") ||
					strings.Contains(err.Error(), "fixture-private-detail") {
					t.Fatalf("unconfirmed creation not safely reported: %v", err)
				}
				assertSafeDataPowerErrorTree(t, err, "fixture-private-detail")
				// After removing the fault, read the exact attempted resource;
				// it is present, and was not treated as safe to remove.
				d.client.Transport = base
				if kind == "file" {
					there, err := d.stored(context.Background(), name)
					if err != nil || !there {
						t.Fatal("applied file was not retained")
					}
				} else {
					r, err := d.call(context.Background(), http.MethodGet, path+"/"+name, "fixture read staged object", nil)
					if err != nil || text(component(r[kind])["name"]) != name {
						t.Fatal("applied object was not retained")
					}
				}
			})
		}
	}
}

func assertSafeDataPowerErrorTree(t *testing.T, err error, forbidden string) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), forbidden) {
		t.Fatal("private detail retained in error tree")
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range u.Unwrap() {
			assertSafeDataPowerErrorTree(t, child, forbidden)
		}
	case interface{ Unwrap() error }:
		assertSafeDataPowerErrorTree(t, u.Unwrap(), forbidden)
	}
}

func TestDataPowerNonStageAuthRefusalAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, method, body string
		status             int
		unknown            bool
	}{
		{"read auth refusal", http.MethodGet, "fixture-private-detail", 401, false},
		{"plain auth refusal", http.MethodPut, "fixture-private-detail", 403, false},
		{"structured contradiction", http.MethodPut, `{"changed":true}`, 403, true},
		{"gateway timeout", http.MethodPut, "fixture-private-detail", 408, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Device{origin: "https://fixture.example.test", client: &http.Client{Transport: outcomeTransport(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					r.Body.Close()
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}}
			_, err := d.call(t.Context(), tc.method, configBase+"fixture", "fixture operation", nil)
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("wrong status disposition: %v", err)
			}
			assertSafeDataPowerErrorTree(t, err, "fixture-private-detail")
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := &Device{origin: "https://fixture.example.test", client: &http.Client{Transport: outcomeTransport(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			r.Body.Close()
		}
		cancel()
		return nil, fmt.Errorf("fixture-private-detail: %w", io.EOF)
	})}}
	_, err := d.call(ctx, http.MethodPut, configBase+"fixture", "fixture operation", nil)
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) || !errors.Is(err, io.EOF) {
		t.Fatalf("cancelled dispatch lost typed evidence: %v", err)
	}
	assertSafeDataPowerErrorTree(t, err, "fixture-private-detail")
}
