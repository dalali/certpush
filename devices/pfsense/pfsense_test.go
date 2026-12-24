package pfsense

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

var certificate = func() (c certpush.Certificate) {
	c.CertPEM, c.KeyPEM = testcert.SelfSigned("fw01.example.com")
	return c
}()

func fake(t *testing.T, existing string, rejectSave bool) (*httptest.Server, *[]string, *map[string]any) {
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
			if err := json.NewDecoder(r.Body).Decode(&saved); err != nil {
				t.Errorf("decode certificate request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if rejectSave {
				// pfSense-pkg-RESTAPI Response and ValidationError docs:
				// HTTP 400 with code, status, response_id, message and data.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"code":400,"status":"bad request","response_id":"VALIDATION_ERROR","message":"Invalid certificate input.","data":[]}`))
				return
			}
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
	srv, calls, saved := fake(t, "", false)
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, Insecure: true})
	if err := d.Install(context.Background(), certificate); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 || (*calls)[1] != "POST /api/v2/system/certificate" || (*saved)["prv"] != string(certificate.KeyPEM) || (*saved)["descr"] != "certpush" {
		t.Fatalf("calls %v saved %v", *calls, *saved)
	}
	if (*calls)[2] != "PATCH /api/v2/system/webgui/settings" {
		t.Fatalf("calls %v", *calls)
	}
}

func TestUpdateWhenPresent(t *testing.T) {
	srv, calls, saved := fake(t, `,{"id":1,"refid":"bbb","descr":"certpush"}`, false)
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, Insecure: true})
	if err := d.Install(context.Background(), certificate); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 || (*calls)[1] != "PATCH /api/v2/system/certificate" ||
		(*calls)[2] != "PATCH /api/v2/system/webgui/settings" || (*saved)["id"] != float64(1) {
		t.Fatalf("calls %v saved %v", *calls, *saved)
	}
}

func TestSaveValidationErrorDoesNotSwitchWebGUI(t *testing.T) {
	srv, calls, _ := fake(t, "", true)
	d, err := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), certificate)
	if err == nil || !strings.Contains(err.Error(), "save certificate") ||
		!strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "Invalid certificate input") {
		t.Fatalf("pfSense validation error = %v", err)
	}
	if len(*calls) != 2 || (*calls)[1] != "POST /api/v2/system/certificate" {
		t.Fatalf("failed save must not select a WebGUI certificate: %v", *calls)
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
