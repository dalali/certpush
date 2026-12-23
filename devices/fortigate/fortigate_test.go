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
	"github.com/dalali/certpush/internal/testcert"
)

func TestImportAndSwitch(t *testing.T) {
	var imported map[string]string
	var global, vpn map[string]string
	var deleted []string
	var cas []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v2/monitor/vpn-certificate/local/import":
			_ = json.NewDecoder(r.Body).Decode(&imported)
			_, _ = w.Write([]byte(`{"http_method":"POST","status":"success","http_status":200}`))
		case "POST /api/v2/monitor/vpn-certificate/ca/import":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			if b["import_method"] != "file" || b["scope"] != "global" {
				w.WriteHeader(400)
				return
			}
			pemCA, _ := base64.StdEncoding.DecodeString(b["file_content"])
			cas = append(cas, string(pemCA))
			if len(cas) == 2 {
				// FortiOS answers -328 when the CA is already in its store.
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"http_method":"POST","status":"error","http_status":500,"error":-328}`))
				return
			}
			_, _ = w.Write([]byte(`{"http_method":"POST","status":"success","http_status":200}`))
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
	leaf, key := testcert.SelfSigned("fw01.example.com")
	ica1, _ := testcert.SelfSigned("Intermediate 1")
	ica2, _ := testcert.SelfSigned("Intermediate 2")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: append(append([]byte{}, ica1...), ica2...), KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	// Each intermediate goes into the CA store; "already exists" (-328) is fine.
	if len(cas) != 2 || cas[0] != string(ica1) || cas[1] != string(ica2) {
		t.Fatalf("CA imports %q", cas)
	}
	if imported["certname"] != "certpush-20270101-020304" || imported["type"] != "regular" || imported["scope"] != "global" {
		t.Fatalf("import body %v", imported)
	}
	if c, _ := base64.StdEncoding.DecodeString(imported["file_content"]); string(c) != string(leaf)+string(ica1)+string(ica2) {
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

func TestErrorStatusInBody(t *testing.T) {
	// FortiOS can answer HTTP 200 with "status":"error"; that must fail.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"http_method":"POST","status":"error","http_status":500,"error":-23}`))
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Token: "tok", AdminGUI: true, Insecure: true})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")})
	if err == nil || !strings.Contains(err.Error(), "-23") {
		t.Fatalf("got %v", err)
	}
}

func TestCAImportFailureStops(t *testing.T) {
	var switched bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/monitor/vpn-certificate/ca/import":
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"status":"error","http_status":500,"error":-1}`))
		case "/api/v2/cmdb/system/global":
			switched = true
			_, _ = w.Write([]byte(`{"status":"success"}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success"}`))
		}
	}))
	defer srv.Close()
	leaf, key := testcert.SelfSigned("fw")
	ica, _ := testcert.SelfSigned("ica")
	d, _ := New(Config{BaseURL: srv.URL, Token: "tok", AdminGUI: true, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: ica, KeyPEM: key}); err == nil || switched {
		t.Fatalf("err %v switched %v", err, switched)
	}
}

func TestConfigFromEnvAdminGUIByDefault(t *testing.T) {
	t.Setenv("CERTPUSH_FORTIGATE_URL", "https://fw01.example.com")
	t.Setenv("CERTPUSH_FORTIGATE_TOKEN", "tok")
	t.Setenv("CERTPUSH_FORTIGATE_ADMIN_GUI", "")
	c, err := ConfigFromEnv()
	if err != nil || !c.AdminGUI {
		t.Fatalf("%+v %v", c, err)
	}
}
