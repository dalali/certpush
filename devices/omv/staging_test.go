package omv

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

func TestStagingInstallOutcomes(t *testing.T) {
	const newID = "11111111-2222-4333-8444-555555555555"
	const marker = "fixture-private-data"
	for _, target := range []string{"CertificateMgmt.set", "WebGui.setSettings"} {
		type stageCase struct {
			name    string
			status  int
			body    string
			unknown bool
			valid   bool
		}
		cases := []stageCase{
			{"drop", 0, "", true, false},
			{"canceled", 200, "", true, false},
			{"truncated", 200, "", true, false},
			{"empty", 200, "", true, false},
			{"malformed", 200, "{" + marker, true, false},
			{"missing", 200, `{"error":null}`, true, false},
			{"duplicate", 200, `{"response":null,"response":null,"error":null}`, true, false},
			{"500", 500, marker, true, false},
			{"502", 502, `{"response":null,"error":null}`, true, false},
			{"invalid refusal", 500, `{"response":null,"error":{}}`, true, false},
			{"contradictory refusal", 500, `{"response":{},"error":{"code":1}}`, true, false},
			{"duplicate refusal", 500, `{"response":null,"error":{"code":1,"CODE":2}}`, true, false},
			{"oversized", 200, `{"response":null,"error":null}` + strings.Repeat(" ", (8<<20)+1), true, false},
			{"refused 500", 500, `{"response":null,"error":{"code":0,"message":"` + marker + `"}}`, false, false},
			{"refused 200", 200, `{"response":null,"error":{"code":1,"message":"` + marker + `"}}`, false, false},
			{"403", 403, marker, false, false},
			{"307", 307, "", false, false},
			{"308", 308, "", false, false},
			{"valid", 200, `{"response":{"uuid":"` + newID + `"},"error":null}`, false, true},
		}
		if target == "CertificateMgmt.set" {
			cases = append(cases,
				stageCase{"invalid ID", 200, `{"response":{"uuid":"bad"},"error":null}`, true, false},
				stageCase{"new sentinel", 200, `{"response":{"uuid":"` + newUUID + `"},"error":null}`, true, false},
				stageCase{"missing ID", 200, `{"response":{},"error":null}`, true, false},
				stageCase{"duplicate ID", 200, `{"response":{"uuid":"bad","uuid":"` + newID + `"},"error":null}`, true, false},
			)
		} else {
			cases = append(cases, stageCase{"null success", 200, `{"response":null,"error":null}`, false, true})
		}
		for _, tc := range cases {
			t.Run(target+"/"+tc.name, func(t *testing.T) {
				var mu sync.Mutex
				var calls []string
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/replay" {
						mu.Lock()
						calls = append(calls, "replay")
						mu.Unlock()
						_, _ = io.WriteString(w, `{"response":{"uuid":"`+newID+`"},"error":null}`)
						return
					}
					var req struct{ Service, Method string }
					if json.NewDecoder(r.Body).Decode(&req) != nil {
						t.Error("invalid request")
						w.WriteHeader(400)
						return
					}
					call := req.Service + "." + req.Method
					mu.Lock()
					calls = append(calls, call)
					mu.Unlock()
					if call == target {
						switch tc.name {
						case "canceled":
							cancel()
							<-r.Context().Done()
							return
						case "drop":
							c, _, err := w.(http.Hijacker).Hijack()
							if err != nil {
								t.Error("hijack failed")
								return
							}
							_ = c.Close()
							return
						case "truncated":
							w.Header().Set("Content-Length", "1024")
							_, _ = io.WriteString(w, `{"response":`)
							return
						}
						if tc.status == 307 || tc.status == 308 {
							w.Header().Set("Location", "/replay")
						}
						w.WriteHeader(tc.status)
						_, _ = io.WriteString(w, tc.body)
						return
					}
					var result any
					switch call {
					case "Session.login", "Session.logout", "Config.applyChanges", "CertificateMgmt.delete", "WebGui.setSettings":
					case "WebGui.getSettings":
						result = webGUI{SSLPort: 443}
					case "CertificateMgmt.getList":
						result = map[string]any{"data": []map[string]string{{"uuid": "old-managed", "comment": "certpush"}}}
					case "Config.isDirty":
						result = false
					case "CertificateMgmt.set":
						result = map[string]string{"uuid": newID}
					default:
						t.Error("unexpected RPC")
						w.WriteHeader(500)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"response": result, "error": nil})
				}))
				defer srv.Close()
				d, err := New(Config{BaseURL: srv.URL, Username: "fixture-admin", Password: "fixture-password", HTTPClient: srv.Client()})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(ctx, cert())
				if tc.name == "canceled" && !errors.Is(err, context.Canceled) {
					t.Error("missing cancellation cause")
				}
				if (err == nil) != tc.valid || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
					t.Errorf("incorrect disposition: success=%t unknown=%t", err == nil, errors.Is(err, certpush.ErrOutcomeUnknown))
				}
				// Check each reachable error, not only the outer wrapper.
				var inspect func(error)
				inspect = func(e error) {
					if e == nil {
						return
					}
					if strings.Contains(e.Error(), marker) {
						t.Error("raw response retained")
					}
					switch u := e.(type) {
					case interface{ Unwrap() error }:
						inspect(u.Unwrap())
					case interface{ Unwrap() []error }:
						for _, v := range u.Unwrap() {
							inspect(v)
						}
					}
				}
				inspect(err)
				if tc.name == "refused 500" {
					var se *httpx.StatusError
					if !errors.As(err, &se) || se.Code != 500 || se.Body != "" {
						t.Error("missing sanitized HTTP status")
					}
				}
				want := []string{"Session.login", "WebGui.getSettings", "CertificateMgmt.getList", "Config.isDirty", "CertificateMgmt.set"}
				if target == "WebGui.setSettings" || tc.valid {
					want = append(want, "WebGui.setSettings")
				}
				if tc.valid {
					want = append(want, "Config.applyChanges", "CertificateMgmt.delete", "Config.applyChanges")
				}
				want = append(want, "Session.logout")
				mu.Lock()
				defer mu.Unlock()
				if !reflect.DeepEqual(calls, want) {
					t.Errorf("incorrect RPC sequence: %v", calls)
				}
			})
		}
	}
}

// The transport can return a complete buffered reply at the same time the
// caller cancels. Unlike a dropped connection, reading it need not surface
// the cancellation. Preserve both causes if the reply is ambiguous, without
// changing the disposition of a parsed refusal or valid acknowledgment.
func TestStagingBufferedReplyCancellation(t *testing.T) {
	const id = "11111111-2222-4333-8444-555555555555"
	const marker = "fixture-private-data"
	type stageCase struct {
		name              string
		status            int
		body              string
		unknown, canceled bool
	}
	for _, target := range []string{"CertificateMgmt.set", "WebGui.setSettings"} {
		cases := []stageCase{
			{"server failure", 500, `{}`, true, true},
			{"missing", 200, `{}`, true, true},
			{"malformed", 200, "{" + marker, true, true},
			{"conflicting", 200, `{"response":null,"error":{"code":1},"error":null}`, true, true},
			{"refused HTTP", 500, `{"response":null,"error":{"code":1,"message":"` + marker + `"}}`, false, false},
			{"refused RPC", 200, `{"response":null,"error":{"code":1,"message":"` + marker + `"}}`, false, false},
			{"valid", 200, `{"response":{"uuid":"` + id + `"},"error":null}`, false, true},
		}
		if target == "CertificateMgmt.set" {
			cases = append(cases, stageCase{"invalid UUID", 200, `{"response":{"uuid":"` + marker + `"},"error":null}`, true, true})
		} else {
			cases = append(cases, stageCase{"valid null", 200, `{"response":null,"error":null}`, false, true})
		}
		for _, tc := range cases {
			t.Run(target+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls []string
				client := &http.Client{Transport: logoutTestTransport(func(r *http.Request) (*http.Response, error) {
					defer r.Body.Close()
					var request struct{ Service, Method string }
					if json.NewDecoder(r.Body).Decode(&request) != nil {
						t.Fatal("invalid request")
					}
					call := request.Service + "." + request.Method
					calls = append(calls, call)
					status := http.StatusOK
					var response string
					if call == target {
						cancel()
						status, response = tc.status, tc.body
					} else {
						switch call {
						case "Session.login":
							response = `{"response":{"authenticated":true},"error":null}`
						case "WebGui.getSettings":
							response = `{"response":{"sslport":443},"error":null}`
						case "CertificateMgmt.getList":
							response = `{"response":{"data":[{"uuid":"old-managed","comment":"certpush"}]},"error":null}`
						case "Config.isDirty":
							response = `{"response":false,"error":null}`
						case "CertificateMgmt.set":
							response = `{"response":{"uuid":"` + id + `"},"error":null}`
						case "Session.logout":
							response = `{"response":null,"error":null}`
						default:
							t.Fatal("unexpected RPC")
						}
					}
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(response))}, nil
				})}
				d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture-admin", Password: "fixture-password", HTTPClient: client})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(ctx, cert())
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.Canceled) != tc.canceled {
					t.Errorf("incorrect disposition: unknown=%t canceled=%t", errors.Is(err, certpush.ErrOutcomeUnknown), errors.Is(err, context.Canceled))
				}
				if tc.status == 500 {
					var status *httpx.StatusError
					if !errors.As(err, &status) || status.Code != 500 || status.Body != "" {
						t.Error("missing sanitized status")
					}
				}
				if err != nil && strings.Contains(err.Error(), marker) {
					t.Error("response exposed")
				}
				want := []string{"Session.login", "WebGui.getSettings", "CertificateMgmt.getList", "Config.isDirty", "CertificateMgmt.set"}
				if target == "WebGui.setSettings" {
					want = append(want, target)
				}
				want = append(want, "Session.logout")
				if !reflect.DeepEqual(calls, want) {
					t.Errorf("incorrect RPC sequence: %v", calls)
				}
			})
		}
	}
}
