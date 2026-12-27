package caddy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
)

type adminFixtureTransport func(*http.Request) (*http.Response, error)

func (f adminFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// The Caddy config API returns JSON and an ETag for a successful GET.
// https://caddyserver.com/docs/api#concurrent-config-changes
// These transport fixtures never reach a network or send a real certificate.
func TestInstallStopsAfterUnusableAdminRead(t *testing.T) {
	const config = `{"certificates":{"load_pem":[]}}`
	const detail = "local fixture read detail"
	for _, tc := range []struct {
		name string
		want string
		body func() io.Reader
	}{
		{
			name: "valid JSON prefix with read error",
			want: "cannot read Admin API config response",
			body: func() io.Reader {
				return io.MultiReader(strings.NewReader(config), iotest.ErrReader(errors.New(detail)))
			},
		},
		{
			name: "valid JSON prefix beyond read limit",
			want: "cannot read Admin API config response",
			body: func() io.Reader {
				return io.MultiReader(strings.NewReader(config), strings.NewReader(strings.Repeat(" ", 8<<20)))
			},
		},
		{
			name: "incomplete JSON delivered normally",
			want: "unexpected config object",
			body: func() io.Reader { return strings.NewReader(`{"certificates":`) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			client := &http.Client{Transport: adminFixtureTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.Path != tlsPath {
					t.Fatal("unexpected request after an unusable config read")
				}
				reads++
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Etag": {firstETag}},
					Body:       io.NopCloser(tc.body()),
				}, nil
			})}
			d := deviceFor(t, "https://admin.example.test", client)
			err := d.Install(t.Context(), bundle())
			if err == nil || !strings.Contains(err.Error(), tc.want) ||
				strings.Contains(err.Error(), detail) {
				t.Fatalf("expected a generic config read failure, got %v", err)
			}
			if reads != 1 {
				t.Fatalf("expected one config read, got %d", reads)
			}
		})
	}
}

func TestInstallDisconnectOrCancelDuringAdminRead(t *testing.T) {
	const detail = "local fixture transport detail"
	for _, tc := range []struct {
		name   string
		cancel bool
	}{
		{name: "disconnect"},
		{name: "canceled read", cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reads := 0
			client := &http.Client{Transport: adminFixtureTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.Path != tlsPath {
					t.Fatal("unexpected request after a failed config read")
				}
				reads++
				if tc.cancel {
					cancel()
					return nil, r.Context().Err()
				}
				return nil, errors.New(detail)
			})}
			err := deviceFor(t, "https://admin.example.test", client).Install(ctx, bundle())
			if tc.cancel {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("expected cancellation, got %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "Admin API GET request failed") ||
				strings.Contains(err.Error(), detail) {
				t.Fatalf("expected a generic transport failure, got %v", err)
			}
			if reads != 1 {
				t.Fatalf("expected one config read, got %d", reads)
			}
		})
	}
}
