package fortigate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

func TestImportAndSwitch(t *testing.T) {
	var imported map[string]string
	var global, vpn map[string]string
	var deleted []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v2/monitor/vpn-certificate/local/import":
			_ = json.NewDecoder(r.Body).Decode(&imported)
			_, _ = w.Write([]byte(`{"status":"success"}`))
		case "PUT /api/v2/cmdb/system/global":
			_ = json.NewDecoder(r.Body).Decode(&global)
			_, _ = w.Write([]byte(`{"status":"success"}`))
		case "PUT /api/v2/cmdb/vpn.ssl/settings":
			_ = json.NewDecoder(r.Body).Decode(&vpn)
			_, _ = w.Write([]byte(`{"status":"success"}`))
		case "GET /api/v2/cmdb/vpn.certificate/local":
			_, _ = w.Write([]byte(`{"results":[{"name":"Fortinet_Factory"},{"name":"certpush-20261101-000000"},{"name":"certpush-20270101-020304"}]}`))
		default:
			if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v2/cmdb/vpn.certificate/local/") {
				deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/api/v2/cmdb/vpn.certificate/local/"))
				return
			}
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Token: "tok", AdminGUI: true, SSLVPN: true, Cleanup: true, Insecure: true,
		now: func() time.Time { return time.Date(2027, 1, 1, 2, 3, 4, 0, time.UTC) }})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n"), ChainPEM: []byte("CHAIN\n"), KeyPEM: []byte("KEY\n")}); err != nil {
		t.Fatal(err)
	}
	if imported["certname"] != "certpush-20270101-020304" || imported["type"] != "regular" || imported["scope"] != "global" {
		t.Fatalf("import body %v", imported)
	}
	if c, _ := base64.StdEncoding.DecodeString(imported["file_content"]); string(c) != "CERT\nCHAIN\n" {
		t.Fatalf("file_content %q", c)
	}
	if global["admin-server-cert"] != "certpush-20270101-020304" || vpn["servercert"] != "certpush-20270101-020304" {
		t.Fatalf("switch %v %v", global, vpn)
	}
	if len(deleted) != 1 || deleted[0] != "certpush-20261101-000000" {
		t.Fatalf("cleanup deleted %v", deleted)
	}
}

func TestLongPrefixRejected(t *testing.T) {
	d, _ := New(Config{BaseURL: "https://fw", Token: "t", NamePrefix: strings.Repeat("x", 30)})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")}); err == nil {
		t.Fatal("expected name length error")
	}
}
