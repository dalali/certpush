package fritzbox

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// AVM documents the session entry page and the invalid session ID:
// https://fritz.com/fileadmin/user_upload/Global/Service/Schnittstellen/AVM%20Technical%20Note%20-%20Session%20ID_englisch.pdf#page=1
func TestInstallNeverUploadsWithoutEstablishedSession(t *testing.T) {
	const password = "fixture-password"
	for _, tc := range []struct {
		name, initial, want string
		status              int
		posts               int32
		cancel              bool
	}{
		{name: "unavailable login", status: http.StatusServiceUnavailable, want: "503"},
		{name: "malformed session", initial: "<SessionInfo>", want: "unexpected answer"},
		{name: "canceled login", cancel: true, want: "read login challenge"},
		{name: "rejected login", initial: "<SessionInfo><Challenge>fixture-challenge</Challenge></SessionInfo>", posts: 1, want: "sign in failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			release := make(chan struct{})
			var gets, posts atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/login_sid.lua" || r.URL.Query().Get("version") != "2" {
					t.Error("request outside login endpoint before a session exists")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				switch r.Method {
				case http.MethodGet:
					gets.Add(1)
					if tc.cancel {
						cancel()
						select {
						case <-release:
						case <-time.After(10 * time.Second):
							t.Error("client did not return on cancellation")
						}
						return
					}
					if tc.status != 0 {
						w.WriteHeader(tc.status)
						return
					}
					_, _ = io.WriteString(w, tc.initial)
				case http.MethodPost:
					posts.Add(1)
					_, _ = io.WriteString(w, "<SessionInfo><SID>"+noSession+"</SID></SessionInfo>")
				default:
					t.Error("unexpected method")
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer s.Close()
			d, err := New(Config{BaseURL: s.URL, Password: password, HTTPClient: s.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, rsaCert())
			close(release)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), password) {
				t.Error("expected a useful login error without the fixture password")
			}
			if tc.cancel && !errors.Is(err, context.Canceled) {
				t.Error("login did not preserve context cancellation")
			}
			if gets.Load() != 1 || posts.Load() != tc.posts {
				t.Errorf("GET/POST count = %d/%d, want 1/%d", gets.Load(), posts.Load(), tc.posts)
			}
		})
	}
}
