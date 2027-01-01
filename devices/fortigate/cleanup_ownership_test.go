package fortigate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestCleanupOnlySelectsOlderManagedNames(t *testing.T) {
	const prefix = "fixture-cert"
	const old = prefix + "-20261231-235959"
	const current = prefix + "-20270101-000000"
	const local = "/api/v2/cmdb/vpn.certificate/local"
	for _, tc := range []struct {
		name                   string
		cleanup, refuseBinding bool
	}{
		{name: "custom prefix", cleanup: true},
		{name: "cleanup disabled"},
		{name: "binding refused", cleanup: true, refuseBinding: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var deleted []string
			listed := 0
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/v2/monitor/vpn-certificate/local/import":
					_, _ = w.Write([]byte(`{"status":"success"}`))
				case r.Method == http.MethodPut && r.URL.Path == "/api/v2/cmdb/system/global":
					if tc.refuseBinding {
						w.WriteHeader(http.StatusForbidden)
					} else {
						_, _ = w.Write([]byte(`{"status":"success"}`))
					}
				case r.Method == http.MethodGet && r.URL.Path == local:
					listed++
					names := []string{
						old, current, prefix + "-backup", prefix + "-20261301-000000",
						prefix + "-20261231-235959-extra", prefix + "-lab-20261231-235959",
						prefix + "-20270101-000001", "certpush-20261231-235959",
					}
					rows := make([]map[string]string, 0, len(names))
					for _, name := range names {
						rows = append(rows, map[string]string{"name": name})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"results": rows})
				case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, local+"/"):
					deleted = append(deleted, strings.TrimPrefix(r.URL.Path, local+"/"))
					_, _ = w.Write([]byte(`{"status":"success"}`))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			cfg := Config{BaseURL: srv.URL, Token: "fixture-token", NamePrefix: prefix, AdminGUI: true, Cleanup: tc.cleanup, Insecure: true,
				now: func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("fixture.example.test")
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			srv.Close()
			if (err != nil) != tc.refuseBinding {
				t.Fatalf("unexpected install result: %v", err)
			}
			if tc.cleanup && !tc.refuseBinding {
				if listed != 1 || !reflect.DeepEqual(deleted, []string{old}) {
					t.Fatalf("cleanup selected %v after %d list calls, want only the older managed object", deleted, listed)
				}
			} else if listed != 0 || len(deleted) != 0 {
				t.Fatal("cleanup ran without opt-in or after a failed binding")
			}
		})
	}
}
