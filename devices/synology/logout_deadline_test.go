package synology

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// The documented DSM session operations use synthetic responses:
// https://global.download.synology.com/download/Document/Software/DeveloperGuide/Firmware/DSM/All/enu/DSM_Login_Web_API_Guide_enu.pdf
func TestLogoutHasIndependentDeadline(t *testing.T) {
	const sid, token = "fixture-session", "fixture-token"
	cert := testCert()
	for _, tc := range []struct {
		name           string
		fail, canceled bool
	}{
		{name: "successful import"},
		{name: "refused import", fail: true},
		{name: "canceled import", canceled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			var cleanup context.Context
			reply := func(body string) *http.Response {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
			}
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				q := r.URL.Query()
				method := q.Get("method")
				if method == "" && r.Method == http.MethodPost && len(calls) == 0 {
					method = "login"
				}
				calls = append(calls, r.Method+" "+method)
				if r.URL.Path != "/webapi/entry.cgi" {
					t.Error("unexpected fixture endpoint")
				}
				if method != "login" && (q.Get("_sid") != sid || r.Header.Get("X-SYNO-TOKEN") != token) {
					t.Error("request did not preserve the established session")
				}
				switch method {
				case "login":
					return reply(`{"success":true,"data":{"sid":"` + sid + `","synotoken":"` + token + `"}}`), nil
				case "list":
					return reply(`{"success":true,"data":{"certificates":[]}}`), nil
				case "import":
					if q.Get("SynoToken") != token {
						t.Error("import did not preserve its session query token")
					}
					if tc.canceled {
						cancel()
						return nil, r.Context().Err()
					}
					if tc.fail {
						return reply(`{"success":false,"error":{"code":105}}`), nil
					}
					return reply(`{"success":true}`), nil
				case "logout":
					cleanup = r.Context()
					deadline, ok := cleanup.Deadline()
					if left := time.Until(deadline); !ok || left <= 0 || left > 5*time.Second || cleanup.Err() != nil {
						t.Error("logout did not receive its own live bounded context")
					}
					return nil, context.DeadlineExceeded
				default:
					return nil, errors.New("unexpected fixture request")
				}
			})}
			d, err := New(Config{BaseURL: "https://nas.example.test", Username: "fixture-user", Password: "fixture-password", HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, cert)
			switch {
			case tc.canceled:
				if !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("logout replaced caller cancellation")
				}
			case tc.fail:
				if err == nil || !strings.Contains(err.Error(), "DSM error code 105") || errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("logout replaced original refusal")
				}
			default:
				if err != nil {
					t.Fatal("logout replaced successful install result")
				}
			}
			if err != nil && (strings.Contains(err.Error(), sid) || strings.Contains(err.Error(), token)) {
				t.Fatal("session details escaped in install result")
			}
			if !slices.Equal(calls, []string{"POST login", "GET list", "POST import", "GET logout"}) {
				t.Fatal("unexpected fixture operation sequence")
			}
			if cleanup == nil || !errors.Is(cleanup.Err(), context.Canceled) {
				t.Fatal("logout context was not released after cleanup")
			}
		})
	}
}
