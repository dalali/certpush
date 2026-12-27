package avi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// These synthetic payloads exercise the documented portal settings read:
// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/systemconfiguration/get/
func TestInstallStopsBeforeStagingOnUnusablePortalRead(t *testing.T) {
	const valid = `{"portal_configuration":{"sslkeyandcertificate_refs":[]}}`
	leaf, key := testcert.SelfSigned("controller.example.test")
	for _, tc := range []struct {
		name, body, want string
		shortRead        bool
	}{
		{name: "transport cuts short a valid JSON prefix", body: valid, want: "invalid response for read portal settings", shortRead: true},
		{name: "response exceeds read limit", body: valid + strings.Repeat(" ", 1<<20), want: "invalid response for read portal settings"},
		{name: "portal configuration omitted", body: `{}`, want: "did not return portal configuration"},
		{name: "certificate references have the wrong shape", body: `{"portal_configuration":{"sslkeyandcertificate_refs":42}}`, want: "invalid portal certificate references"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var observed []string
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := r.Method + " " + r.URL.Path
				mu.Lock()
				observed = append(observed, call)
				mu.Unlock()
				switch call {
				case "POST /login":
					http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "fixture-session", Path: "/"})
					http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "fixture-csrf", Path: "/"})
				case "GET " + systemPath:
					if tc.shortRead {
						w.Header().Set("Content-Length", strconv.Itoa(len(tc.body)+1))
					}
					_, _ = io.WriteString(w, tc.body)
				case "POST /logout":
				default:
					t.Error("unexpected mutation after an unusable portal read")
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer s.Close()
			d, err := New(testConfig(t, s))
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(observed, []string{"POST /login", "GET " + systemPath, "POST /logout"}) {
				t.Fatal("an incomplete read must stop before staging and close the session")
			}
		})
	}
}
