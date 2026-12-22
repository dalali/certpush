package truenas

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

func TestImportSwitchRestart(t *testing.T) {
	var created map[string]string
	var general map[string]int
	var calls []string
	polls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer key" {
			w.WriteHeader(401)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v2.0/certificate":
			_ = json.NewDecoder(r.Body).Decode(&created)
			_, _ = w.Write([]byte(`42`))
		case "GET /api/v2.0/core/get_jobs":
			polls++
			if polls < 2 {
				_, _ = w.Write([]byte(`[{"id":42,"state":"RUNNING"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":42,"state":"SUCCESS"}]`))
		case "GET /api/v2.0/certificate":
			if r.URL.Query().Get("name") == "certpush-20270210031500" {
				_, _ = w.Write([]byte(`[{"id":7,"name":"certpush-20270210031500"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":1,"name":"truenas_default"},{"id":5,"name":"certpush-20261201000000"},{"id":7,"name":"certpush-20270210031500"}]`))
		case "PUT /api/v2.0/system/general":
			_ = json.NewDecoder(r.Body).Decode(&general)
			_, _ = w.Write([]byte(`{}`))
		case "DELETE /api/v2.0/certificate/id/5":
			_, _ = w.Write([]byte(`99`))
		case "GET /api/v2.0/system/general/ui_restart":
			_, _ = w.Write([]byte(`null`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", Cleanup: true, Insecure: true, pollEvery: time.Millisecond,
		now: func() time.Time { return time.Date(2027, 2, 10, 3, 15, 0, 0, time.UTC) }})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C\n"), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	if created["create_type"] != "CERTIFICATE_CREATE_IMPORTED" || created["name"] != "certpush-20270210031500" || created["privatekey"] != "K\n" {
		t.Fatalf("created %v", created)
	}
	if general["ui_certificate"] != 7 {
		t.Fatalf("general %v", general)
	}
	all := strings.Join(calls, "|")
	if !strings.Contains(all, "DELETE /api/v2.0/certificate/id/5") || strings.Contains(all, "/id/1") || !strings.HasSuffix(all, "GET /api/v2.0/system/general/ui_restart") {
		t.Fatalf("calls %v", calls)
	}
}

func TestFailedJob(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2.0/certificate" {
			_, _ = w.Write([]byte(`3`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":3,"state":"FAILED","error":"Certificate and private key do not match"}]`))
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", Insecure: true, pollEvery: time.Millisecond})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")})
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("got %v", err)
	}
}
