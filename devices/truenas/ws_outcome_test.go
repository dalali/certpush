package truenas

import (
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
	"golang.org/x/net/websocket"
)

func TestWebSocketMutationReceiptAndRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, mode       string
		unknown, success bool
		calls            []string
	}{
		{"lost create, exact owned object", "lost-exact", false, true, []string{"auth.login_with_api_key", "certificate.create", "auth.login_with_api_key", "certificate.query", "system.general.update", "system.general.ui_restart"}},
		{"lost create, absent object", "lost-absent", true, false, []string{"auth.login_with_api_key", "certificate.create", "auth.login_with_api_key", "certificate.query"}},
		{"lost create, duplicates", "lost-duplicate", true, false, []string{"auth.login_with_api_key", "certificate.create", "auth.login_with_api_key", "certificate.query"}},
		{"lost create, wrong name", "lost-wrong", true, false, []string{"auth.login_with_api_key", "certificate.create", "auth.login_with_api_key", "certificate.query"}},
		{"create explicit refusal", "create-refused", false, false, []string{"auth.login_with_api_key", "certificate.create"}},
		{"create execution error", "create-execution", true, false, []string{"auth.login_with_api_key", "certificate.create"}},
		{"create contradictory result and error", "create-contradict", true, false, []string{"auth.login_with_api_key", "certificate.create"}},
		{"create missing result", "create-missing", true, false, []string{"auth.login_with_api_key", "certificate.create"}},
		{"create zero job id", "create-zero", true, false, []string{"auth.login_with_api_key", "certificate.create"}},
		{"job wrong ID", "wrong-job", true, false, []string{"auth.login_with_api_key", "certificate.create", "core.get_jobs"}},
		{"lost binding reply", "update-lost", true, false, []string{"auth.login_with_api_key", "certificate.create", "core.get_jobs", "system.general.update"}},
		{"binding refusal", "update-refused", false, false, []string{"auth.login_with_api_key", "certificate.create", "core.get_jobs", "system.general.update"}},
		{"binding incorrect ID", "update-wrong", true, false, []string{"auth.login_with_api_key", "certificate.create", "core.get_jobs", "system.general.update"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			var name string
			const stagedID = 17
			mux := http.NewServeMux()
			mux.Handle("/api/current", websocket.Handler(func(ws *websocket.Conn) {
				for {
					var req struct {
						ID     int
						Method string
						Params []json.RawMessage
					}
					if e := websocket.JSON.Receive(ws, &req); e != nil {
						return
					}
					mu.Lock()
					calls = append(calls, req.Method)
					msg := map[string]any{"jsonrpc": "2.0", "id": req.ID}
					drop := false
					switch req.Method {
					case "auth.login_with_api_key":
						msg["result"] = true
					case "certificate.create":
						var arg struct{ Name string }
						if len(req.Params) != 1 || json.Unmarshal(req.Params[0], &arg) != nil || arg.Name == "" {
							t.Error("missing attempt identity")
						}
						name = arg.Name
						switch tc.mode {
						case "create-refused":
							msg["error"] = map[string]any{"code": -32602, "message": "fixture-secret"}
						case "create-execution":
							msg["error"] = map[string]any{"code": -32001, "message": "fixture-secret"}
						case "create-contradict":
							msg["result"] = 31
							msg["error"] = map[string]any{"code": -32001, "message": "fixture-secret"}
						case "create-missing":
						case "create-zero":
							msg["result"] = 0
						default:
							if strings.HasPrefix(tc.mode, "lost-") {
								drop = true
							} else {
								msg["result"] = 31
							}
						}
					case "core.get_jobs":
						jid := 31
						if tc.mode == "wrong-job" {
							jid = 99
						}
						msg["result"] = []any{map[string]any{"id": jid, "state": "SUCCESS", "result": map[string]any{"id": stagedID, "name": name}}}
					case "certificate.query":
						var opts struct{ Select []string }
						var filters [][]string
						if len(req.Params) != 2 || json.Unmarshal(req.Params[0], &filters) != nil || json.Unmarshal(req.Params[1], &opts) != nil || len(filters) != 1 || !slices.Equal(filters[0], []string{"name", "=", name}) || !slices.Equal(opts.Select, []string{"id", "name"}) {
							t.Error("lookup not restricted to exact public metadata")
						}
						switch tc.mode {
						case "lost-absent":
							msg["result"] = []any{}
						case "lost-duplicate":
							msg["result"] = []any{map[string]any{"id": stagedID, "name": name}, map[string]any{"id": 18, "name": name}}
						case "lost-wrong":
							msg["result"] = []any{map[string]any{"id": stagedID, "name": "other"}}
						default:
							msg["result"] = []any{map[string]any{"id": stagedID, "name": name}}
						}
					case "system.general.update":
						var input struct {
							ID int `json:"ui_certificate"`
						}
						if len(req.Params) != 1 || json.Unmarshal(req.Params[0], &input) != nil || input.ID != stagedID {
							t.Error("wrong staged ID for activation")
						}
						switch tc.mode {
						case "update-lost":
							drop = true
						case "update-refused":
							msg["error"] = map[string]any{"code": -32602, "message": "fixture-secret"}
						case "update-wrong":
							msg["result"] = map[string]int{"ui_certificate": 99}
						default:
							msg["result"] = map[string]int{"ui_certificate": stagedID}
						}
					case "system.general.ui_restart":
						msg["result"] = nil
					default:
						t.Error("unexpected RPC")
					}
					mu.Unlock()
					if drop {
						return
					}
					if e := websocket.JSON.Send(ws, msg); e != nil {
						return
					}
				}
			}))
			mux.HandleFunc("/api/v2.0/", func(w http.ResponseWriter, r *http.Request) {
				t.Error("REST fallback after a WS mutation")
				w.WriteHeader(500)
			})
			srv := httptest.NewTLSServer(mux)
			defer srv.Close()
			d, e := New(Config{BaseURL: srv.URL, APIKey: "fixture", Insecure: true, pollEvery: time.Millisecond, JobTimeout: time.Second})
			if e != nil {
				t.Fatal(e)
			}
			e = d.Install(t.Context(), wsCert)
			if (e == nil) != tc.success || errors.Is(e, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("wrong outcome: %v", e)
			}
			if e != nil && strings.Contains(e.Error(), "fixture-secret") {
				t.Fatal("raw refusal leaked")
			}
			if strings.HasSuffix(tc.mode, "lost") && !errors.Is(e, io.EOF) && !errors.Is(e, io.ErrUnexpectedEOF) {
				t.Fatal("missing lost transport cause")
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, tc.calls) {
				t.Fatalf("observed %v; want %v", calls, tc.calls)
			}
		})
	}
}

func TestRPCReceiptRejectsContradictoryDecisions(t *testing.T) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"ID":1,"result":true}`,
		`{"jsonrpc":"2.0","id":1,"result":true,"Error":{"code":-32001,"message":"bad"}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":null,"message":"bad"}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad","data":{"success":true}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32001}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"ui_certificate":7,"UI_CERTIFICATE":8}}`,
		`{"jsonrpc":"2.0","id":1}`,
		`{"jsonrpc":"1.0","id":1,"result":true}`,
		`{"jsonrpc":"2.0","id":1,"result":true} {}`,
		`{"jsonrpc":"2.0","id":1,"result":true,"success":false}`,
		`{"jsonrpc":"2.0","id":1,"result":true,"http_status":500}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad"},"success":true}`,
	} {
		if _, _, _, ok := decodeRPCResponse([]byte(s), 1); ok {
			t.Fatal("ambiguous receipt accepted")
		}
	}
}
