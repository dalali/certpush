package eaton

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type importBoundaryTransport func(*http.Request) (*http.Response, error)

func (f importBoundaryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Synthetic replies for the documented session and certificate-service flow.
// https://documenter.getpostman.com/view/7058770/2sAYBSjt7J
func TestInterruptedChainImportDoesNotRetryAndLogsOut(t *testing.T) {
	leaf, chain, _ := testcert.Issued(false, "ups.example.test")
	const bearer = "fixture-access-token"
	const login, discover, upload, logout = "POST " + tokenPath, "GET " + webserverPath, "POST " + importPath, "DELETE " + tokenPath
	for _, tc := range []struct {
		name   string
		cancel bool
		cause  error
	}{
		{"response lost", false, io.ErrUnexpectedEOF},
		{"canceled while importing", true, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			reply := func(s string) *http.Response {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(s))}
			}
			transport := importBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				step := r.Method + " " + r.URL.Path
				calls = append(calls, step)
				if step != login && r.Header.Get("Authorization") != "Bearer "+bearer {
					t.Error("operation did not use the established fixture session")
				}
				switch step {
				case login:
					return reply(`{"access_token":"` + bearer + `"}`), nil
				case discover:
					return reply("{}"), nil
				case upload:
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil || !strings.Contains(body["certificate"], strings.TrimSpace(string(chain))) {
						t.Error("expected the full chain in the single upload")
					}
					if tc.cancel {
						cancel()
						return nil, r.Context().Err()
					}
					return nil, io.ErrUnexpectedEOF
				case logout:
					if r.Context().Err() != nil {
						t.Error("logout reused the canceled install context")
					}
					return reply("{}"), nil
				default:
					return nil, errors.New("unexpected fixture request")
				}
			})
			d, err := New(Config{BaseURL: "https://ups.example.test", Username: "fixture-user", Password: "fixture-password", HTTPClient: &http.Client{Transport: transport}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.ImportSigned(ctx, certpush.Certificate{CertPEM: leaf, ChainPEM: chain})
			if !errors.Is(err, tc.cause) || strings.Contains(err.Error(), bearer) {
				t.Fatal("expected the transport cause without exposing session data")
			}
			if !slices.Equal(calls, []string{login, discover, upload, logout}) {
				t.Fatal("an interrupted chain upload must stop without retrying and log out once")
			}
		})
	}
}
