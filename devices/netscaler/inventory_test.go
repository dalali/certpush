package netscaler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// The older implementation listed files and running certificate-key
// references after save, then treated that snapshot as deletion permission.
// Even a complete inventory is not an atomic exclusion of other writers;
// missing key references are an additional reason not to prune.
func TestSuccessfulInstallNeverPrunesFromInventory(t *testing.T) {
	const oldCert = "web-20270101-000000.crt"
	const oldKey = "web-20270101-000000.key"
	const current = `{"certkey":"web","cert":"/nsconfig/ssl/` + newCert + `","key":"` + newKey + `"}`
	for _, tc := range []struct{ name, inventory string }{
		{"missing list", `{"errorcode":0}`},
		{"empty list", `{"sslcertkey":[]}`},
		{"inventory without just saved pair", `{"sslcertkey":[{"certkey":"other","cert":"other.crt","key":"other.key"}]}`},
		{"name only elsewhere", `{"sslcertkey":[` + current + `,{"certkey":"other"}]}`},
		{"keyless intermediate with omitted key", `{"sslcertkey":[` + current + `,{"certkey":"issuer","cert":"issuer.crt"}]}`},
		{"current row missing key", `{"sslcertkey":[{"certkey":"web","cert":"` + newCert + `"}]}`},
		{"used cert on row without key", `{"sslcertkey":[` + current + `,{"certkey":"other","cert":"/nsconfig/ssl/` + oldCert + `"}]}`},
		{"embedded refusal", `{"errorcode":12345,"sslcertkey":[` + current + `]}`},
		{"different files on current pair", `{"sslcertkey":[{"certkey":"web","cert":"other.crt","key":"other.key"}]}`},
		{"key used elsewhere", `{"sslcertkey":[` + current + `,{"certkey":"other","cert":"other.crt","key":"/nsconfig/ssl/` + oldKey + `"}]}`},
		{"known keyless intermediate", `{"sslcertkey":[` + current + `,{"certkey":"issuer","cert":"issuer.crt","key":""}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, f := fake(t, map[string]map[string]string{"web": {"cert": oldCert, "key": oldKey}})
			f.files[oldCert], f.files[oldKey] = "prior certificate", "prior key"
			reads, deletes := 0, 0
			client := &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet && (r.URL.Path == "/nitro/v1/config/systemfile" || r.URL.Path == "/nitro/v1/config/sslcertkey") {
					reads++
					if strings.HasSuffix(r.URL.Path, "/sslcertkey") {
						return pairReply(r, 200, tc.inventory), nil
					}
					return pairReply(r, 200, `{"systemfile":[{"filename":"`+oldCert+`"},{"filename":"`+oldKey+`"}]}`), nil
				}
				if r.Method == http.MethodDelete {
					deletes++
				}
				w := httptest.NewRecorder()
				srv.Config.Handler.ServeHTTP(w, r)
				resp := w.Result()
				resp.Request = r
				return resp, nil
			})}
			leaf, key := testcert.SelfSigned("server.example.test")
			d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "nsroot", Password: "pw", CertKey: "web", Save: true, nonce: fixedNonce, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			if err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
				t.Fatal(err)
			}
			if reads != 0 || deletes != 0 || f.files[oldCert] != "prior certificate" || f.files[oldKey] != "prior key" {
				t.Fatal("historical inventory triggered unsafe pruning")
			}
			if f.certkeys["web"]["cert"] != newCert || f.certkeys["web"]["key"] != newKey || f.files[newCert] != string(leaf) || f.files[newKey] != string(key) {
				t.Fatal("new pair was not correctly staged and bound")
			}
		})
	}
}
