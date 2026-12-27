package synology

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// The documented DSM authentication envelope and session-close request
// are simulated here. Inventory replies are synthetic.
// https://global.download.synology.com/download/Document/Software/DeveloperGuide/Firmware/DSM/All/enu/DSM_Login_Web_API_Guide_enu.pdf
func TestIncompleteInventoryStopsImportAndLogsOut(t *testing.T) {
	const sid, token = "fixture-session", "fixture-token"
	for _, tc := range []struct {
		name   string
		cancel bool
		want   error
	}{
		{"read error after usable JSON prefix", false, io.ErrUnexpectedEOF},
		{"cancellation during list", true, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			started := make(chan struct{})
			done := make(chan error, 1)
			var calls []string
			reply := func(body io.Reader) *http.Response {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}
			}
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				method := r.URL.Query().Get("method")
				if method == "" && r.Method == http.MethodPost && len(calls) == 0 {
					method = "login"
				}
				calls = append(calls, r.Method+" "+method)
				switch method {
				case "login":
					return reply(strings.NewReader(`{"success":true,"data":{"sid":"` + sid + `","synotoken":"` + token + `"}}`)), nil
				case "list":
					if tc.cancel {
						select {
						case <-started:
							return nil, errors.New("fixture detected a repeated inventory read")
						default:
							close(started)
						}
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					const prefix = `{"success":true,"data":{"certificates":[]}}`
					return reply(io.MultiReader(strings.NewReader(prefix), iotest.ErrReader(io.ErrUnexpectedEOF))), nil
				case "logout":
					if r.Context().Err() != nil || r.URL.Query().Get("_sid") != sid || r.Header.Get("X-SYNO-TOKEN") != token {
						t.Error("logout must release the same session independently of cancellation")
					}
					return reply(strings.NewReader(`{"success":true}`)), nil
				default:
					return nil, errors.New("fixture detected an unexpected request")
				}
			})
			d, err := New(Config{BaseURL: "https://nas.example.test", Username: "fixture-user", Password: "fixture-password", HTTPClient: &http.Client{Transport: transport}})
			if err != nil {
				t.Fatal(err)
			}
			go func() { done <- d.Install(ctx, testCert()) }()
			if tc.cancel {
				select {
				case <-started:
					cancel()
				case <-done:
					t.Fatal("install finished before inventory was read")
				case <-ctx.Done():
					t.Fatal("inventory request did not start")
				}
			}
			select {
			case err := <-done:
				if !errors.Is(err, tc.want) || strings.Contains(err.Error(), sid) || strings.Contains(err.Error(), token) {
					t.Fatal("expected the inventory error without session details")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("install did not return after inventory failure")
			}
			if !slices.Equal(calls, []string{"POST login", "GET list", "GET logout"}) {
				t.Fatal("inventory failure must log out once without updating certificates")
			}
		})
	}
}
