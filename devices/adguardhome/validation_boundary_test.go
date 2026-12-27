package adguardhome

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

// Synthetic responses for the documented TLS status, validate, and configure endpoints.
// https://github.com/AdguardTeam/AdGuardHome/blob/master/openapi/openapi.yaml
func TestIncompleteOrRejectedValidationDoesNotSave(t *testing.T) {
	leaf, key := testcert.SelfSigned("dns.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	const valid = `{"valid_cert":true,"valid_key":true,"valid_pair":true}`
	for _, tc := range []struct {
		name, reply, want string
		short             bool
	}{
		{"truncated acceptance", valid, "validate certificate", true},
		{"certificate refused", `{"valid_cert":false,"valid_key":true,"valid_pair":true}`, "certificate valid false", false},
		{"key refused", `{"valid_cert":true,"valid_key":false,"valid_pair":true}`, "key valid false", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := r.Method + " " + r.URL.Path
				mu.Lock()
				calls = append(calls, call)
				mu.Unlock()
				switch call {
				case "GET /control/tls/status":
					_, _ = io.WriteString(w, `{"enabled":true,"port_https":443,"server_name":"dns.example.test"}`)
				case "POST /control/tls/validate":
					if tc.short {
						w.Header().Set("Content-Length", strconv.Itoa(len(tc.reply)+1))
					}
					_, _ = io.WriteString(w, tc.reply)
				default:
					t.Error("unexpected request after incomplete or rejected validation")
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, Username: "fixture-user", Password: "fixture-password", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), cert)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected a safe validation failure containing %q", tc.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, []string{"GET /control/tls/status", "POST /control/tls/validate"}) {
				t.Fatal("validation must stop before saving and must not be repeated")
			}
		})
	}
}
