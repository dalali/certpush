package opnsense

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dalali/certpush"
)

func TestUpdateInPlaceAndRestart(t *testing.T) {
	var calls []string
	var body map[string]map[string]string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "k" || p != "s" {
			w.WriteHeader(401)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/api/trust/cert/search":
			_, _ = w.Write([]byte(`{"rows":[{"uuid":"u-1","descr":"Web GUI default"},{"uuid":"u-2","descr":"certpush"}],"total":2}`))
		case "/api/trust/cert/set/u-2", "/api/trust/cert/add":
			_ = json.NewDecoder(r.Body).Decode(&body)
			_, _ = w.Write([]byte(`{"result":"saved","uuid":"u-2"}`))
		case "/api/core/service/restart/webgui":
			_, _ = w.Write([]byte(`{"result":"ok"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", RestartWebGUI: true, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C\n"), ChainPEM: []byte("I\n"), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	want := []string{"GET /api/trust/cert/search", "POST /api/trust/cert/set/u-2", "POST /api/core/service/restart/webgui"}
	for i := range want {
		if calls[i] != want[i] {
			t.Fatalf("calls %v", calls)
		}
	}
	if body["cert"]["crt_payload"] != "C\nI\n" || body["cert"]["action"] != "import" || d.Created {
		t.Fatalf("body %v created %v", body, d.Created)
	}
}

func TestValidationErrorSurfaces(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/trust/cert/search" {
			_, _ = w.Write([]byte(`{"rows":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"result":"failed","validations":{"cert.crt_payload":"invalid"}}`))
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")}); err == nil {
		t.Fatal("expected validation error")
	}
}
