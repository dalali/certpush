package portainer

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// The Portainer API authenticates requests using an access token over HTTPS:
// https://docs.portainer.io/api/access
// These tests model client-side transport outcomes, not server responses.
func TestInstallReportsAnUnconfirmedUpload(t *testing.T) {
	const transportDetail = "unpublished fixture transport detail"
	for _, tc := range []struct {
		name   string
		cancel bool
	}{
		{name: "no response"},
		{name: "canceled after starting upload", cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			client := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodPut || r.URL.Scheme != "https" || r.Header.Get("X-API-Key") != fixtureToken {
					t.Error("unexpected upload method, scheme, or authorization header")
				}
				if r.Body != nil {
					_ = r.Body.Close()
				}
				if tc.cancel {
					cancel()
					return nil, r.Context().Err()
				}
				return nil, errors.New(transportDetail)
			})}
			d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureToken, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certificate("panel.example.test"))
			if tc.cancel {
				if !errors.Is(err, context.Canceled) {
					t.Error("upload error did not preserve cancellation")
				}
			} else if err == nil || !strings.Contains(err.Error(), "upload did not return a response") ||
				strings.Contains(err.Error(), transportDetail) || strings.Contains(err.Error(), fixtureToken) {
				t.Error("expected an unconfirmed result without fixture transport details")
			}
			if calls != 1 {
				t.Errorf("upload calls = %d, want 1", calls)
			}
		})
	}
}
