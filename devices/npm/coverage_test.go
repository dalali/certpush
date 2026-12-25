package npm

import (
	"context"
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

// The upstream API reference documents the token and certificate resources:
// https://github.com/NginxProxyManager/nginx-proxy-manager/blob/develop/backend/schema/swagger.json
func TestInstallStopsBeforeUploadOnPreflightFailure(t *testing.T) {
	const token = "fixture-session"
	const password = "fixture-password"
	const login = "POST /api/tokens"
	const list = "GET /api/nginx/certificates"
	const create = "POST /api/nginx/certificates"
	leaf, key := testcert.SelfSigned("proxy.example.test")
	for _, tc := range []struct {
		name, want                  string
		wantCalls                   []string
		noToken, cancel, listDenied bool
		createDenied                bool
	}{
		{name: "no token", want: "sign in: no token", wantCalls: []string{login}, noToken: true},
		{name: "list denied", want: "list certificates", wantCalls: []string{login, list}, listDenied: true},
		{name: "list canceled", want: "list certificates", wantCalls: []string{login, list}, cancel: true},
		{name: "creation denied", want: "create certificate", wantCalls: []string{login, list, create}, createDenied: true},
		{name: "creation without ID", want: "no id in the answer", wantCalls: []string{login, list, create}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			release := make(chan struct{})
			var mu sync.Mutex
			var calls []string
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := r.Method + " " + r.URL.Path
				mu.Lock()
				calls = append(calls, call)
				mu.Unlock()
				if call != login && r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("preflight request lacked the fixture session")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch call {
				case login:
					if tc.noToken {
						_, _ = io.WriteString(w, "{}")
					} else {
						_, _ = io.WriteString(w, `{"token":"`+token+`"}`)
					}
				case list:
					if tc.cancel {
						cancel()
						select {
						case <-release:
						case <-time.After(10 * time.Second):
							t.Error("client did not return on cancellation")
						}
						return
					}
					if tc.listDenied {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					_, _ = io.WriteString(w, "[]")
				case create:
					if tc.createDenied {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					_, _ = io.WriteString(w, "{}")
				default:
					t.Error("upload or host update attempted after a failed preflight")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer s.Close()
			d, err := New(Config{BaseURL: s.URL, Email: "fixture-login", Password: password, HTTPClient: s.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			close(release)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), password) {
				t.Error("expected a useful preflight error without fixture credentials")
			}
			if tc.cancel && !errors.Is(err, context.Canceled) {
				t.Error("the certificate listing error did not preserve cancellation")
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, tc.wantCalls) {
				t.Errorf("operations = %v, want %v", calls, tc.wantCalls)
			}
		})
	}
}
