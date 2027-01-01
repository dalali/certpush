package fortigate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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
	var localNames []string
	var adminUpdates int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v2/monitor/vpn-certificate/local/import":
			// FortiOS Administration Guide, "Uploading certificates using
			// an API", documents the local import endpoint and certname.
			var incoming map[string]string
			if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
				t.Errorf("decode local import: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			localNames = append(localNames, incoming["certname"])
			if imported != nil && imported["certname"] == incoming["certname"] &&
				imported["file_content"] == incoming["file_content"] {
				// Fortinet's "How to check if a certificate and key
				// belong to a CSR" logs error -328 for a duplicate
				// certificate. Its duplicate-certificate troubleshooting tip
				// documents rejection of an already installed certificate.
				// Model that rejection using the existing FortiOS error
				// envelope, even when the transport reports HTTP 200.
				_, _ = w.Write([]byte(`{"http_method":"POST","status":"error","http_status":500,"error":-328}`))
				return
			}
			imported = incoming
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
			adminUpdates++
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
				_, _ = w.Write([]byte(`{"status":"success"}`))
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
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: append(append([]byte{}, ica1...), ica2...), KeyPEM: key}
	if err := d.Install(context.Background(), cert); err != nil {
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
	// Keep the clock fixed to exercise the same name. A rejected local
	// import must not continue to the CA store, GUI switch or cleanup.
	err := d.Install(context.Background(), cert)
	if err == nil || !strings.Contains(err.Error(), "import certpush-20270101-020304") ||
		!strings.Contains(err.Error(), "-328") {
		t.Fatalf("duplicate local import = %v; want the FortiOS body error", err)
	}
	if len(localNames) != 2 || localNames[0] != localNames[1] || len(cas) != 2 ||
		adminUpdates != 1 || len(deleted) != 1 {
		t.Fatalf("duplicate import changed configuration: names=%v, CA imports=%d, admin changes=%d, deletes=%d",
			localNames, len(cas), adminUpdates, len(deleted))
	}
}

func TestLongPrefixRejected(t *testing.T) {
	// Refused when the device is made, before any connection.
	if _, err := New(Config{BaseURL: "https://fw", Token: "t", NamePrefix: strings.Repeat("x", 30)}); err == nil {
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

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// While the web server restarts, a list call can be cut or get no answer at
// all. The wait covers both, from the first call on, and the error says what
// came first.
func TestCleanupWaitEndsWhenACallHangs(t *testing.T) {
	for _, c := range []struct {
		name string
		cut  int // calls that are cut before one hangs
		want error
	}{{"first call", 0, context.DeadlineExceeded}, {"second call", 1, io.EOF}} {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			d, err := New(Config{BaseURL: "https://fortigate.example.test", Token: "t", settle: 300 * time.Millisecond,
				HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if calls++; calls <= c.cut {
						return nil, io.EOF
					}
					<-r.Context().Done()
					return nil, r.Context().Err()
				})}})
			if err != nil {
				t.Fatal(err)
			}
			// The outer limit only keeps a broken wait from hanging the test.
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			err = d.cleanup(ctx, "certpush-20270101-000001")
			if !errors.Is(err, c.want) || ctx.Err() != nil || calls != c.cut+1 {
				t.Fatalf("after %d calls: %v", calls, err)
			}
		})
	}
}

func TestImportRefusalOmitsResponseDetail(t *testing.T) {
	const detail = "fixture diagnostic"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/monitor/vpn-certificate/local/import" {
			t.Error("unexpected request after refused import")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// An HTTP 200 response can carry a device refusal. This fake
		// repeats a public request field, never a key or credential.
		var in map[string]string
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error("could not decode synthetic import request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "error", "error": -328,
			"detail": detail, "echoed_public_certificate": in["file_content"],
		})
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Token: "fixture", AdminGUI: true, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("fw.example.test")
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "error -328") {
		t.Fatal("the fixed device error code was not reported")
	}
	if strings.Contains(err.Error(), detail) || strings.Contains(err.Error(), "echoed_public_certificate") {
		t.Fatal("the error included raw device response detail")
	}
}
