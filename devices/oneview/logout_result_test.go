package oneview

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

type logoutTransport func(*http.Request) (*http.Response, error)

func (f logoutTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestImportResultSurvivesLogoutFailure(t *testing.T) {
	_, crt := csrAndCert(t, true)
	const taskError = "oneview: import task did not complete cleanly (Error)"
	const unknown = "oneview: accepted import outcome unknown"
	for _, tc := range []struct {
		name, state, want string
		unknown, canceled bool
	}{
		{"completed", "Completed", "", false, false},
		{"definite", "Error", taskError, false, false},
		{"unknown", "Warning", unknown, true, false},
		{"canceled", "", unknown, true, true},
	} {
		for _, cleanupFailure := range []string{"refused", "dropped", "timeout"} {
			t.Run(tc.name+"/"+cleanupFailure, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				d, err := New(Config{BaseURL: "https://127.0.0.1", Username: "fixture-user", Password: secret})
				if err != nil {
					t.Fatal(err)
				}
				d.client.Timeout = 0
				var calls []string
				var cleanup context.Context
				reply := func(code int, body string) *http.Response {
					return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}
				}
				d.client.Transport = logoutTransport(func(r *http.Request) (*http.Response, error) {
					if r.Body != nil {
						defer r.Body.Close()
					}
					step := r.Method + " " + r.URL.Path
					calls = append(calls, step)
					if step != "POST "+login && r.Header.Get("Auth") != token {
						t.Error("missing session authentication")
					}
					switch step {
					case "POST " + login:
						return reply(http.StatusOK, `{"sessionID":"`+token+`"}`), nil
					case "PUT " + httpsCert:
						return reply(http.StatusAccepted, `{"uri":"`+taskPath+`","taskState":"Running"}`), nil
					case "GET " + taskPath:
						if tc.canceled {
							cancel()
							return nil, r.Context().Err()
						}
						return reply(http.StatusOK, `{"uri":"`+taskPath+`","taskState":"`+tc.state+`"}`), nil
					case "DELETE " + login:
						cleanup = r.Context()
						deadline, ok := cleanup.Deadline()
						if left := time.Until(deadline); !ok || left <= 0 || left > 5*time.Second || cleanup.Err() != nil {
							t.Error("logout did not receive a live independent deadline")
						}
						switch cleanupFailure {
						case "refused":
							return reply(http.StatusInternalServerError, token), nil
						case "dropped":
							return nil, io.EOF
						default:
							return nil, context.DeadlineExceeded
						}
					default:
						return nil, errors.New("unexpected fixture request")
					}
				})
				err = d.ImportSigned(ctx, certpush.Certificate{CertPEM: crt})
				if tc.want == "" {
					if err != nil {
						t.Fatal("logout failure replaced confirmed import")
					}
				} else if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "logout") || strings.Contains(err.Error(), token) {
					t.Fatalf("logout altered the original result: %v", err)
				}
				if tc.name == "definite" && (err == nil || err.Error() != taskError) {
					t.Fatal("logout changed the definite task failure")
				}
				if errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.Canceled) != tc.canceled || errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("logout changed the original outcome classification")
				}
				if !slices.Equal(calls, []string{"POST " + login, "PUT " + httpsCert, "GET " + taskPath, "DELETE " + login}) {
					t.Fatal("unexpected fixture operation sequence")
				}
				if cleanup == nil || !errors.Is(cleanup.Err(), context.Canceled) {
					t.Fatal("logout context was not released")
				}
			})
		}
	}
}
