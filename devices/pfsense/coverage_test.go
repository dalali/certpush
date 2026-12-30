package pfsense

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestCertificateWorkflowFailureBoundaries(t *testing.T) {
	leaf, key := testcert.SelfSigned("firewall.example.test")
	const (
		list = "GET /api/v2/system/certificates"
		save = "POST /api/v2/system/certificate"
		web  = "PATCH /api/v2/system/webgui/settings"
	)
	for _, tt := range []struct {
		name, listResult, saveResult, want string
		webStatus                          int
		attach                             bool
		calls                              []string
	}{
		{"invalid list", `{"data":`, "", "list certificates", 0, true, []string{list}},
		{"no saved reference", `{"data":[]}`, `{"data":{"descr":"fixture"}}`, "answer had no refid", 0, true, []string{list, save}},
		{"explicit upload only", `{"data":[]}`, `{"data":{"refid":"fixture-id"}}`, "", 0, false, []string{list, save}},
		{"web configuration rejected", `{"data":[]}`, `{"data":{"refid":"fixture-id"}}`, "select certificate for the web GUI", http.StatusForbidden, true, []string{list, save, web}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var got []string
			// API doc: https://pfrest.org/api-docs/
			// All replies are independently authored in the documented
			// response envelope; this is not a running pfSense image.
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				step := r.Method + " " + r.URL.Path
				mu.Lock()
				got = append(got, step)
				mu.Unlock()
				switch step {
				case list:
					_, _ = io.WriteString(w, tt.listResult)
				case save:
					_, _ = io.WriteString(w, tt.saveResult)
				case web:
					if tt.webStatus == 0 {
						t.Error("unexpected GUI mutation")
						return
					}
					w.WriteHeader(tt.webStatus)
				default:
					t.Errorf("unexpected API request %s", step)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer s.Close()
			d, err := New(Config{BaseURL: s.URL, APIKey: "fixture-only-key", WebGUI: tt.attach, HTTPClient: s.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("expected %q, got %v", tt.want, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(got, tt.calls) {
				t.Fatalf("wrong request sequence: %v", got)
			}
		})
	}
}

func TestMissingPrivateKeyStopsBeforePfSenseLogin(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("contacted pfSense without a private key")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer s.Close()
	d, err := New(Config{BaseURL: s.URL, APIKey: "fixture-only-key", WebGUI: true, HTTPClient: s.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certpush.Certificate{}); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("expected local key validation, got %v", err)
	}
}
