package avi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// Synthetic controller replies exercising the public certificate object
// and portal settings operations:
// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/sslkeyandcertificate/post/
// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/systemconfiguration/patch/
func TestInstallRequiresConfirmedControllerState(t *testing.T) {
	const existing = "sslkeyandcertificate-10100000-2000-3000-4000-000000000001"
	const staged = "sslkeyandcertificate-20200000-2000-3000-4000-000000000002"
	for _, tc := range []struct {
		name, want string
		calls      []string
	}{
		{"missing login CSRF cookie", "authenticated CSRF session", []string{"POST /login", "POST /logout"}},
		{"canceled portal read", "read portal settings response unavailable", []string{"POST /login", "GET " + systemPath, "POST /logout"}},
		{"import acknowledged but wrong name", "did not confirm the staged certificate", []string{"POST /login", "GET " + systemPath, "POST " + certsPath, "POST /logout"}},
		{"old portal reference after update", "portal update not confirmed", []string{"POST /login", "GET " + systemPath, "POST " + certsPath, "GET " + systemPath, "PATCH " + systemPath, "POST /logout"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			release := make(chan struct{})
			var mu sync.Mutex
			var calls []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := r.Method + " " + r.URL.Path
				mu.Lock()
				calls = append(calls, call)
				mu.Unlock()
				switch call {
				case "POST /login":
					http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "fixture-session", Path: "/"})
					if tc.name != "missing login CSRF cookie" {
						http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "fixture-csrf", Path: "/"})
					}
				case "GET " + systemPath, "PATCH " + systemPath:
					if tc.name == "canceled portal read" {
						cancel()
						select {
						case <-release:
						case <-time.After(5 * time.Second):
							t.Error("request did not stop after cancellation")
						}
						return
					}
					// An OK PATCH is not confirmation if the controller still references
					// the pre-install portal certificate.
					_ = json.NewEncoder(w).Encode(jsonObj{"portal_configuration": jsonObj{"sslkeyandcertificate_refs": []string{certsPath + "/" + existing}, "http_port": 8080}})
				case "POST " + certsPath:
					var in struct{ Name string }
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.Name == "" {
						t.Error("missing synthetic certificate object name")
					}
					if tc.name == "import acknowledged but wrong name" {
						in.Name = "different-fixture-object"
					}
					_ = json.NewEncoder(w).Encode(jsonObj{"name": in.Name, "uuid": staged})
				case "POST /logout":
				default:
					t.Errorf("unexpected request: %s", call)
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer srv.Close()
			leaf, key := testcert.SelfSigned("avi.example.test")
			d, err := New(testConfig(t, srv))
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			close(release)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("install error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), fixturePass) {
				t.Fatal("install error exposed fixture credentials")
			}
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(calls, tc.calls) {
				t.Fatalf("requests = %v, want %v", calls, tc.calls)
			}
		})
	}
}
