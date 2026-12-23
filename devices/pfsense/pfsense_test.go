package pfsense

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dalali/certpush"
)

func fake(t *testing.T, existing string) (*httptest.Server, *[]string, *map[string]any) {
	var calls []string
	var saved map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "key" {
			w.WriteHeader(401)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v2/system/certificates":
			_, _ = w.Write([]byte(`{"code":200,"data":[{"id":0,"refid":"aaa","descr":"webConfigurator default"}` + existing + `]}`))
		case "POST /api/v2/system/certificate", "PATCH /api/v2/system/certificate":
			_ = json.NewDecoder(r.Body).Decode(&saved)
			_, _ = w.Write([]byte(`{"code":200,"data":{"id":1,"refid":"bbb","descr":"certpush"}}`))
		case "PATCH /api/v2/system/webgui/settings":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			if b["sslcertref"] != "bbb" {
				w.WriteHeader(400)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, &saved
}

func TestCreateWhenMissing(t *testing.T) {
	srv, calls, saved := fake(t, "")
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C\n"), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	if (*calls)[1] != "POST /api/v2/system/certificate" || (*saved)["prv"] != "K\n" || (*saved)["descr"] != "certpush" {
		t.Fatalf("calls %v saved %v", *calls, *saved)
	}
	if (*calls)[2] != "PATCH /api/v2/system/webgui/settings" {
		t.Fatalf("calls %v", *calls)
	}
}

func TestUpdateWhenPresent(t *testing.T) {
	srv, calls, saved := fake(t, `,{"id":1,"refid":"bbb","descr":"certpush"}`)
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C\n"), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	if (*calls)[1] != "PATCH /api/v2/system/certificate" || (*saved)["id"] != float64(1) {
		t.Fatalf("calls %v saved %v", *calls, *saved)
	}
}

func TestConfigFromEnvWebGUIByDefault(t *testing.T) {
	t.Setenv("CERTPUSH_PFSENSE_URL", "https://fw01.example.com")
	t.Setenv("CERTPUSH_PFSENSE_API_KEY", "key")
	t.Setenv("CERTPUSH_PFSENSE_WEBGUI", "")
	c, err := ConfigFromEnv()
	if err != nil || !c.WebGUI {
		t.Fatalf("%+v %v", c, err)
	}
}
