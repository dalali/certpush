package avi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// Synthetic portal and certificate-object replies, based on the documented operations:
// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/systemconfiguration/patch/
// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/sslkeyandcertificate/uuid/delete/
func TestPortalCleanupRequiresSafeReferenceState(t *testing.T) {
	const oldID = "sslkeyandcertificate-12000000-2100-3200-4300-000000000002"
	const freshID = "sslkeyandcertificate-23000000-3200-4300-5400-000000000003"
	const withheld = "fixture text must stay private"
	leaf, key := testcert.SelfSigned("controller.example.test")
	for _, tc := range []struct {
		name, errorText string
		wantOperations  []string
		cleanupUnknown  bool
	}{
		{"canceled read after staging", "recheck portal settings response unavailable", []string{"login", "read", "stage", "recheck", "cleanup read", "delete fresh", "logout"}, false},
		{"unavailable cleanup read", "portal settings changed", []string{"login", "read", "stage", "recheck", "cleanup read", "logout"}, true},
		{"unexpected cleanup reference", "portal settings changed", []string{"login", "read", "stage", "recheck", "cleanup read", "logout"}, true},
		{"cleanup delete refused", "portal settings changed", []string{"login", "read", "stage", "recheck", "cleanup read", "delete fresh", "logout"}, true},
		{"portal sibling changed after patch", "reported other portal changes", []string{"login", "read", "stage", "recheck", "patch", "logout"}, false},
		{"truncated stage receipt", "invalid response for stage portal certificate", []string{"login", "read", "stage", "logout"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var mu sync.Mutex
			var operations []string
			var reads int
			reply := func(w http.ResponseWriter, port int, ref string) {
				if err := json.NewEncoder(w).Encode(jsonObj{"portal_configuration": jsonObj{"sslkeyandcertificate_refs": []string{ref}, "http_port": port}}); err != nil && ctx.Err() == nil {
					t.Error("could not write the synthetic portal reply")
				}
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.Method + " " + r.URL.Path {
				case "POST /login":
					operations = append(operations, "login")
					http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "fixture-session", Path: "/"})
					http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "fixture-csrf", Path: "/"})
				case "GET " + systemPath:
					reads++
					switch reads {
					case 1:
						operations = append(operations, "read")
						reply(w, 8080, certsPath+"/"+oldID)
					case 2:
						operations = append(operations, "recheck")
						if tc.name == "canceled read after staging" {
							cancel()
							<-r.Context().Done()
							panic(http.ErrAbortHandler)
						}
						port := 8081
						if tc.name == "portal sibling changed after patch" {
							port = 8080
						}
						reply(w, port, certsPath+"/"+oldID)
					case 3:
						operations = append(operations, "cleanup read")
						if tc.name == "unavailable cleanup read" {
							http.Error(w, withheld, http.StatusServiceUnavailable)
							return
						}
						ref := certsPath + "/" + oldID
						if tc.name == "unexpected cleanup reference" {
							ref = "/api/unrelated/" + oldID
						}
						reply(w, 8081, ref)
					default:
						t.Error("unexpected portal read retry")
						http.Error(w, withheld, http.StatusBadRequest)
					}
				case "POST " + certsPath:
					operations = append(operations, "stage")
					var in struct{ Name string }
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.Name == "" {
						t.Error("stage did not include a new object name")
					}
					if tc.name == "truncated stage receipt" {
						_, _ = w.Write([]byte("{"))
						return
					}
					_ = json.NewEncoder(w).Encode(jsonObj{"uuid": freshID, "name": in.Name})
				case "PATCH " + systemPath:
					operations = append(operations, "patch")
					reply(w, 8081, certsPath+"/"+freshID)
				case "DELETE " + certsPath + "/" + freshID:
					operations = append(operations, "delete fresh")
					if r.Header.Get("X-CSRFToken") != "fixture-csrf" {
						t.Error("cleanup did not reuse the authenticated session")
					}
					if tc.name == "cleanup delete refused" {
						http.Error(w, withheld, http.StatusForbidden)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				case "POST /logout":
					operations = append(operations, "logout")
				default:
					t.Error("unexpected operation or attempted deletion of a different object")
					http.Error(w, withheld, http.StatusBadRequest)
				}
			}))
			defer server.Close()
			d, err := New(testConfig(t, server))
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), tc.errorText) ||
				strings.Contains(err.Error(), "cleanup not confirmed") != tc.cleanupUnknown ||
				strings.Contains(err.Error(), withheld) {
				t.Fatalf("expected safe diagnostic about %q and cleanup unknown=%v", tc.errorText, tc.cleanupUnknown)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(operations, tc.wantOperations) {
				t.Errorf("operations = %v, want %v", operations, tc.wantOperations)
			}
		})
	}
}
