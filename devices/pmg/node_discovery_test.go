package pmg

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Synthetic responses from the login and node discovery endpoints.
// https://pmg.proxmox.com/pmg-docs/api-viewer/
func TestUnusableNodeDiscoveryStopsBeforeCertificateUpload(t *testing.T) {
	for _, tc := range []struct{ name, reply, want string }{
		{"empty node list", `{"data":[]}`, "PMG listed no nodes"},
		{"node missing its name", `{"data":[{}]}`, "PMG listed no nodes"},
		{"non-list data", `{"data":{}}`, "list nodes: unexpected answer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := r.Method + " " + r.URL.Path
				mu.Lock()
				calls = append(calls, call)
				mu.Unlock()
				switch call {
				case "POST /api2/json/access/ticket":
					_, _ = io.WriteString(w, `{"data":{"ticket":"fixture-ticket","CSRFPreventionToken":"fixture-csrf"}}`)
				case "GET /api2/json/nodes":
					_, _ = io.WriteString(w, tc.reply)
				default:
					t.Error("unexpected request after node discovery failed")
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, Username: "fixture@pam", Password: "fixture-password", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), cert(t))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected a node discovery error containing %q", tc.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, []string{"POST /api2/json/access/ticket", "GET /api2/json/nodes"}) {
				t.Fatal("node discovery failure must stop before selecting or modifying a node")
			}
		})
	}
}
