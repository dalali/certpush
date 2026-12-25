package eaton

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// Eaton documents token creation, retirement, and certificate service calls:
// https://documenter.getpostman.com/view/7058770/2sAYBSjt7J
func TestImportStopsAndClosesSessionOnRefusal(t *testing.T) {
	const token = "fixture-access-token"
	const password = "fixture-password"
	leaf, intermediate, _ := testcert.Issued(false, "ups.example.test")
	for _, tc := range []struct {
		name, want string
		cancel     bool
	}{
		{name: "canceled discovery", want: "read web server certificate service", cancel: true},
		{name: "forbidden import", want: "403"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			release := make(chan struct{})
			var mu sync.Mutex
			var calls []string
			const login = "POST " + tokenPath
			const discovery = "GET " + webserverPath
			const upload = "POST " + importPath
			const logout = "DELETE " + tokenPath
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				step := r.Method + " " + r.URL.Path
				mu.Lock()
				calls = append(calls, step)
				mu.Unlock()
				if step != login && r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("an authenticated operation had no fixture session")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch step {
				case login:
					if r.Header.Get("Authorization") != "" {
						t.Error("login must not reuse a prior bearer token")
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"access_token": token})
				case discovery:
					if tc.cancel {
						cancel()
						select {
						case <-release:
						case <-time.After(10 * time.Second):
							t.Error("client did not return on cancellation")
						}
						return
					}
					_, _ = io.WriteString(w, "{}")
				case upload:
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil || !strings.Contains(body["certificate"], strings.TrimSpace(string(intermediate))) {
						t.Error("the refused attempt must be the full-chain import")
					}
					w.WriteHeader(http.StatusForbidden)
				case logout:
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Error("unexpected operation")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer s.Close()
			d, err := New(Config{BaseURL: s.URL, Username: "fixture-user", Password: password, HTTPClient: s.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.ImportSigned(ctx, certpush.Certificate{CertPEM: leaf, ChainPEM: intermediate})
			close(release)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), password) {
				t.Error("expected a useful error without fixture credentials")
			}
			if tc.cancel && !errors.Is(err, context.Canceled) {
				t.Error("discovery did not preserve context cancellation")
			}
			want := []string{login, discovery}
			if !tc.cancel {
				want = append(want, upload)
			}
			want = append(want, logout)
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, want) {
				t.Errorf("operations = %v, want %v", calls, want)
			}
		})
	}
}
