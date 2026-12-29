package omv

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// The loopback fake is synthetic. The public administrator guides describe
// using an imported certificate for HTTPS and applying web settings:
// https://docs.openmediavault.org/en/stable/administration/general/certificates.html
// https://docs.openmediavault.org/en/stable/administration/general/workbench.html
func TestInstallRefusalAndCancellationStopChanges(t *testing.T) {
	const oldID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	const newID = "11111111-2222-4333-8444-555555555555"
	const password = "fixture-password-marker"
	for _, tc := range []struct {
		name, failAt, want string
		calls              []string
	}{
		{"configuration read canceled", "WebGui.getSettings", "context canceled", []string{"Session.login", "WebGui.getSettings", "Session.logout"}},
		{"import returned no ID", "CertificateMgmt.set", "didn't return the new certificate's ID", []string{"Session.login", "WebGui.getSettings", "CertificateMgmt.getList", "Config.isDirty", "CertificateMgmt.set", "Session.logout"}},
		{"UI settings refused", "WebGui.setSettings", "HTTP 403", []string{"Session.login", "WebGui.getSettings", "CertificateMgmt.getList", "Config.isDirty", "CertificateMgmt.set", "WebGui.setSettings", "Session.logout"}},
		{"apply refused", "Config.applyChanges", "HTTP 503", []string{"Session.login", "WebGui.getSettings", "CertificateMgmt.getList", "Config.isDirty", "CertificateMgmt.set", "WebGui.setSettings", "Config.applyChanges", "Session.logout"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var mu sync.Mutex
			var calls []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct{ Service, Method string }
				if r.Method != http.MethodPost || r.URL.Path != "/rpc.php" || json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("invalid RPC request")
					w.WriteHeader(400)
					return
				}
				call := req.Service + "." + req.Method
				mu.Lock()
				calls = append(calls, call)
				mu.Unlock()
				if call == tc.failAt {
					switch call {
					case "WebGui.getSettings":
						cancel()
					case "CertificateMgmt.set":
					case "WebGui.setSettings":
						w.WriteHeader(http.StatusForbidden)
						return
					case "Config.applyChanges":
						w.WriteHeader(http.StatusServiceUnavailable)
						_, _ = w.Write([]byte(`{"response":null,"error":{"code":1,"message":"fixture refused"}}`))
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{}, "error": nil})
					return
				}
				var result any
				switch call {
				case "Session.login":
					result = map[string]bool{"authenticated": true}
				case "WebGui.getSettings":
					result = webGUI{Port: 80, EnableSSL: true, SSLPort: 443, SSLCertificateRef: oldID}
				case "CertificateMgmt.getList":
					result = map[string]any{"data": []map[string]string{{"uuid": oldID, "comment": "certpush"}}}
				case "CertificateMgmt.set":
					result = map[string]string{"uuid": newID}
				case "Config.isDirty":
					result = false
				case "WebGui.setSettings", "Session.logout":
				default:
					t.Errorf("unexpected call: %s", call)
					w.WriteHeader(500)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"response": result, "error": nil})
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, Username: "fixture-admin", Password: password, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, cert())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("install error = %v, want %q", err, tc.want)
			}
			if tc.failAt == "WebGui.getSettings" && !errors.Is(err, context.Canceled) {
				t.Fatalf("install error = %v, want wrapped context cancellation", err)
			}
			if strings.Contains(err.Error(), password) {
				t.Fatal("install error exposed fixture password")
			}
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(calls, tc.calls) {
				t.Fatalf("calls = %v, want %v", calls, tc.calls)
			}
		})
	}
}
