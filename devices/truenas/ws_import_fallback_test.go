package truenas

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// Synthetic equivalents of the TrueNAS WebSocket certificate operations:
// https://api.truenas.com/v25.10/api_methods_certificate.create.html
// https://api.truenas.com/v25.10/api_methods_certificate.query.html
func TestWebSocketImportFallbackConfinesLookup(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"missing created object resolved by its exact name", ""},
		{"direct job result", ""},
		{"duplicate lookup", "imported but could not find it"},
		{"wrong name", "imported but could not find it"},
		{"missing name", "imported but could not find it"},
		{"missing ID", "imported but could not find it"},
		{"zero ID", "imported but could not find it"},
		{"negative ID", "imported but could not find it"},
		{"empty lookup", "imported but could not find it"},
		{"lookup refused", "imported but could not find it"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			const freshID = 17
			var mu sync.Mutex
			var calls []string
			mux := http.NewServeMux()
			mux.Handle("/api/current", websocket.Handler(func(ws *websocket.Conn) {
				var stagedName string
				for {
					var req struct {
						ID     int               `json:"id"`
						Method string            `json:"method"`
						Params []json.RawMessage `json:"params"`
					}
					if err := websocket.JSON.Receive(ws, &req); err != nil {
						return
					}
					mu.Lock()
					calls = append(calls, req.Method)
					mu.Unlock()
					msg := map[string]any{"jsonrpc": "2.0", "id": req.ID}
					switch req.Method {
					case "auth.login_with_api_key":
						msg["result"] = true
					case "certificate.create":
						var input struct{ Name string }
						if len(req.Params) != 1 || json.Unmarshal(req.Params[0], &input) != nil || input.Name == "" {
							t.Error("create did not supply a managed certificate name")
						}
						stagedName = input.Name
						msg["result"] = 31
					case "core.get_jobs":
						var created any
						if tc.mode == "direct job result" {
							created = map[string]any{"id": freshID, "name": stagedName}
						}
						msg["result"] = []any{map[string]any{"id": 31, "state": "SUCCESS", "result": created}}
					case "certificate.query":
						var byName [][]string
						var projection struct{ Select []string }
						if len(req.Params) != 2 || json.Unmarshal(req.Params[0], &byName) != nil ||
							json.Unmarshal(req.Params[1], &projection) != nil ||
							!reflect.DeepEqual(byName, [][]string{{"name", "=", stagedName}}) ||
							!slices.Equal(projection.Select, []string{"id", "name"}) {
							t.Error("lookup was not confined to the staged name and public metadata")
						}
						switch tc.mode {
						case "duplicate lookup":
							msg["result"] = []any{map[string]any{"id": freshID, "name": stagedName}, map[string]any{"id": freshID + 1, "name": stagedName}}
						case "wrong name":
							msg["result"] = []any{map[string]any{"id": freshID, "name": stagedName + "-other"}}
						case "missing name":
							msg["result"] = []any{map[string]any{"id": freshID}}
						case "missing ID":
							msg["result"] = []any{map[string]any{"name": stagedName}}
						case "zero ID":
							msg["result"] = []any{map[string]any{"name": stagedName, "id": 0}}
						case "negative ID":
							msg["result"] = []any{map[string]any{"name": stagedName, "id": -1}}
						case "empty lookup":
							msg["result"] = []any{}
						case "lookup refused":
							msg["error"] = map[string]any{"code": -32001, "message": "fixture lookup rejected"}
						default:
							msg["result"] = []any{map[string]any{"id": freshID, "name": stagedName}}
						}
					case "system.general.update":
						var in struct {
							Certificate int `json:"ui_certificate"`
						}
						if len(req.Params) != 1 || json.Unmarshal(req.Params[0], &in) != nil || in.Certificate != freshID {
							t.Error("portal binding did not use the confirmed object")
						}
						msg["result"] = map[string]any{"ui_certificate": in.Certificate}
					case "system.general.ui_restart":
						msg["result"] = nil
					default:
						t.Error("unexpected operation during import fallback")
						msg["error"] = map[string]any{"code": -32601, "message": "fixture has no such operation"}
					}
					if err := websocket.JSON.Send(ws, msg); err != nil {
						return
					}
				}
			}))
			srv := httptest.NewTLSServer(mux)
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api-key", Insecure: true, pollEvery: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), wsCert)
			wantCalls := []string{"auth.login_with_api_key", "certificate.create", "core.get_jobs"}
			if tc.mode != "direct job result" {
				wantCalls = append(wantCalls, "certificate.query")
			}
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				wantCalls = append(wantCalls, "system.general.update", "system.general.ui_restart")
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected import reconciliation error, got %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, wantCalls) {
				t.Fatalf("calls = %v, want %v", calls, wantCalls)
			}
		})
	}
}
