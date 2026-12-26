package netscaler

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestRemoveOldRequiresUsableCertificateInventory(t *testing.T) {
	const oldKey = "web-20270101-000000.key"
	const oldCert = "web-20270101-000000.crt"
	const crt = "web-20270301-000000.crt"
	const key = "web-20270301-000000.key"
	const current = `{"certkey":"web","cert":"/nsconfig/ssl/` + crt + `","key":"` + key + `"}`

	// Synthetic inventories for NITRO sslcertkey GET (all), whose detailed
	// records carry the identity and certificate and key filenames:
	// https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/api-reference/configuration/sslcertkey.html
	for _, tc := range []struct {
		name      string
		inventory string
		want      []string
	}{
		{"missing list", `{"errorcode":0}`, nil},
		{"empty list", `{"sslcertkey":[]}`, nil},
		{"inventory without just saved pair", `{"sslcertkey":[{"certkey":"other","cert":"other.crt","key":"other.key"}]}`, nil},
		{"name only elsewhere", `{"sslcertkey":[` + current + `,{"certkey":"other"}]}`, nil},
		{"keyless intermediate with omitted key", `{"sslcertkey":[` + current + `,{"certkey":"issuer","cert":"issuer.crt"}]}`, []string{oldCert}},
		{"current row missing key", `{"sslcertkey":[{"certkey":"web","cert":"` + crt + `"}]}`, nil},
		{"used cert on row without key", `{"sslcertkey":[` + current + `,{"certkey":"other","cert":"/nsconfig/ssl/` + oldCert + `"}]}`, nil},
		{"embedded refusal", `{"errorcode":12345,"sslcertkey":[` + current + `]}`, nil},
		{"different files on current pair", `{"sslcertkey":[{"certkey":"web","cert":"other.crt","key":"other.key"}]}`, nil},
		{"key used elsewhere", `{"sslcertkey":[` + current + `,{"certkey":"other","cert":"other.crt","key":"/nsconfig/ssl/` + oldKey + `"}]}`, []string{oldCert}},
		{"known keyless intermediate", `{"sslcertkey":[` + current + `,{"certkey":"issuer","cert":"issuer.crt","key":""}]}`, []string{oldCert, oldKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var removed []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/nitro/v1/config/systemfile":
					_, _ = w.Write([]byte(`{"systemfile":[{"filename":"` + oldCert + `"},{"filename":"` + oldKey + `"},{"filename":"` + crt + `"},{"filename":"` + key + `"}]}`))
				case r.Method == http.MethodGet && r.URL.Path == "/nitro/v1/config/sslcertkey":
					_, _ = w.Write([]byte(tc.inventory))
				case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/nitro/v1/config/systemfile/"):
					mu.Lock()
					removed = append(removed, strings.TrimPrefix(r.URL.Path, "/nitro/v1/config/systemfile/"))
					mu.Unlock()
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			t.Cleanup(srv.Close)
			d, err := New(Config{BaseURL: srv.URL, HTTPClient: srv.Client(), CertKey: "web"})
			if err != nil {
				t.Fatal(err)
			}
			d.removeOld(t.Context(), crt, key)
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(removed, tc.want) {
				t.Fatalf("removed %v, want %v", removed, tc.want)
			}
		})
	}
}
