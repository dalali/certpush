package vcenter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestReplaceTLS(t *testing.T) {
	var body map[string]string
	var loggedOut bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/session":
			if u, p, _ := r.BasicAuth(); u != "administrator@vsphere.local" || p != "pw" {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`"sess-1"`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/vcenter/certificate-management/vcenter/tls":
			if r.Header.Get("vmware-api-session-id") != "sess-1" {
				w.WriteHeader(401)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.WriteHeader(204)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/session":
			loggedOut = true
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	leaf, key := testcert.SelfSigned("vcsa01.example.com")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	root, _ := testcert.SelfSigned("Fake Root")
	d, _ := New(Config{BaseURL: srv.URL, Username: "administrator@vsphere.local", Password: "pw", RootCertPEM: root, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: append(leaf, inter...), KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(body["cert"], "BEGIN CERTIFICATE") != 1 || body["key"] != string(key) {
		t.Fatalf("cert/key not sent as expected")
	}
	if strings.Count(body["root_cert"], "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("root_cert should hold intermediate + root, got %d", strings.Count(body["root_cert"], "BEGIN CERTIFICATE"))
	}
	if !loggedOut {
		t.Fatal("session not closed")
	}
	if d.Address() != strings.TrimPrefix(srv.URL, "https://") {
		t.Fatal(d.Address())
	}
}

func TestBadLogin(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("x"), KeyPEM: []byte("k")}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("got %v", err)
	}
}
