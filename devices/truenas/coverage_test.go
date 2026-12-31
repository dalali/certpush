package truenas

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// The synthetic loopback fake models certificate creation as a job and the
// separate update and restart of the UI. Public TrueNAS API descriptions:
// https://api.truenas.com/v25.10/api_methods_certificate.create.html
// https://api.truenas.com/v25.10/api_methods_system.general.update.html
// https://api.truenas.com/v25.04/jobs.html
func TestRESTStopsBeforeCleanupOnInstallFailure(t *testing.T) {
	const token = "fixture-token-marker"
	for _, tc := range []struct {
		name, last, want string
		status           int
		lookup           string
	}{
		{"wrong key", "POST /api/v2.0/certificate", "HTTP 401", 401, ""},
		{"missing result", "GET /api/v2.0/certificate", "could not find", 0, `[]`},
		{"duplicate exact matches", "GET /api/v2.0/certificate", "could not find", 0, `[{"id":7,"name":"MATCH"},{"id":8,"name":"MATCH"}]`},
		{"wrong name", "GET /api/v2.0/certificate", "could not find", 0, `[{"id":7,"name":"unrelated"}]`},
		{"missing ID", "GET /api/v2.0/certificate", "could not find", 0, `[{"name":"MATCH"}]`},
		{"zero ID", "GET /api/v2.0/certificate", "could not find", 0, `[{"id":0,"name":"MATCH"}]`},
		{"missing name", "GET /api/v2.0/certificate", "could not find", 0, `[{"id":7}]`},
		{"nonpositive ID", "GET /api/v2.0/certificate", "could not find", 0, `[{"id":-1,"name":"MATCH"}]`},
		{"UI rejects import", "PUT /api/v2.0/system/general", "HTTP 403", 403, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stopped atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := r.Method + " " + r.URL.Path
				if stopped.Load() {
					t.Errorf("request after final step: %s", call)
					w.WriteHeader(500)
					return
				}
				if r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("expected configured authorization header")
				}
				if call == tc.last {
					stopped.Store(true)
					if tc.status != 0 {
						w.WriteHeader(tc.status)
					} else {
						fmt.Fprint(w, strings.ReplaceAll(tc.lookup, `"MATCH"`, fmt.Sprintf("%q", r.URL.Query().Get("name"))))
					}
					return
				}
				switch call {
				case "POST /api/v2.0/certificate":
					fmt.Fprint(w, `42`)
				case "GET /api/v2.0/core/get_jobs":
					fmt.Fprint(w, `[{"id":42,"state":"SUCCESS"}]`)
				case "GET /api/v2.0/certificate":
					if r.URL.Query().Get("name") == "" {
						t.Error("missing imported certificate name")
					}
					fmt.Fprintf(w, `[{"id":7,"name":%q}]`, r.URL.Query().Get("name"))
				default:
					t.Errorf("unexpected request: %s", call)
					w.WriteHeader(500)
				}
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: token, API: APIREST, Cleanup: true, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("fixture-leaf"), KeyPEM: []byte("fixture-key-marker")})
			if err == nil || !strings.Contains(err.Error(), tc.want) || !stopped.Load() {
				t.Fatalf("install error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "fixture-key-marker") {
				t.Fatal("install error exposed fixture credentials")
			}
		})
	}
}

func TestRESTCancelWhileImportJobIsPending(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var observed atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v2.0/certificate":
			fmt.Fprint(w, `42`)
		case "GET /api/v2.0/core/get_jobs":
			observed.Store(true)
			cancel()
			fmt.Fprint(w, `[{"id":42,"state":"RUNNING"}]`)
		default:
			t.Errorf("unexpected request after cancellation: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-key", API: APIREST, Cleanup: true, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(ctx, certpush.Certificate{CertPEM: []byte("fixture-leaf"), KeyPEM: []byte("fixture-key-marker")})
	if !errors.Is(err, context.Canceled) || !observed.Load() {
		t.Fatalf("install error = %v, want cancellation during the import job", err)
	}
}

func TestRESTSuccessfulImportDoesNotProveServedCertificate(t *testing.T) {
	var restarted atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v2.0/certificate":
			fmt.Fprint(w, `42`)
		case "GET /api/v2.0/core/get_jobs":
			fmt.Fprint(w, `[{"id":42,"state":"SUCCESS"}]`)
		case "GET /api/v2.0/certificate":
			fmt.Fprintf(w, `[{"id":7,"name":%q}]`, r.URL.Query().Get("name"))
		case "PUT /api/v2.0/system/general":
		case "GET /api/v2.0/system/general/ui_restart":
			restarted.Store(true)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-key", API: APIREST, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("nas.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil || !restarted.Load() {
		t.Fatalf("import and restart did not complete: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = certpush.Verify(ctx, d.Address(), "nas.example.com", leaf)
	if err == nil || !strings.Contains(err.Error(), "serves ") || !strings.Contains(err.Error(), "expected ") {
		t.Fatalf("verification error = %v, want served-leaf mismatch", err)
	}
}
