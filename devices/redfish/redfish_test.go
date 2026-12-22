package redfish

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
)

// fakeBMC serves the parts of the DMTF Redfish tree that the provider uses.
type fakeBMC struct {
	csrBody     map[string]any
	replaceBody map[string]any
}

func (f *fakeBMC) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	js := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if u, p, ok := r.BasicAuth(); !ok || u != "root" || p != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				js(w, map[string]any{"error": map[string]any{"message": "bad credentials"}})
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("/redfish/v1/Managers", auth(func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"Members": []any{map[string]string{"@odata.id": "/redfish/v1/Managers/1"}}})
	}))
	mux.HandleFunc("/redfish/v1/Managers/1", auth(func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"NetworkProtocol": map[string]string{"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol"}})
	}))
	mux.HandleFunc("/redfish/v1/Managers/1/NetworkProtocol", auth(func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"HTTPS": map[string]any{"Certificates": map[string]string{"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates"}}})
	}))
	mux.HandleFunc("/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates", auth(func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"Members": []any{map[string]string{"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1"}}})
	}))
	mux.HandleFunc("/redfish/v1/CertificateService/Actions/CertificateService.GenerateCSR", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("GenerateCSR method %s", r.Method)
		}
		_ = json.NewDecoder(r.Body).Decode(&f.csrBody)
		js(w, map[string]any{"CSRString": "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n"})
	}))
	mux.HandleFunc("/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate", auth(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&f.replaceBody)
		w.WriteHeader(http.StatusNoContent)
	}))
	return mux
}

func newFake(t *testing.T) (*fakeBMC, *Device) {
	f := &fakeBMC{}
	srv := httptest.NewTLSServer(f.handler(t))
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, Username: "root", Password: "secret", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	return f, d
}

func TestGenerateCSRDiscoversCollection(t *testing.T) {
	f, d := newFake(t)
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "bmc01.example.com", AlternativeNames: []string{"bmc01.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(csr), "CERTIFICATE REQUEST") {
		t.Fatalf("unexpected CSR %q", csr)
	}
	coll := f.csrBody["CertificateCollection"].(map[string]any)["@odata.id"]
	if coll != "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates" {
		t.Fatalf("wrong collection %v", coll)
	}
	if f.csrBody["CommonName"] != "bmc01.example.com" || f.csrBody["Country"] != "US" {
		t.Fatalf("unexpected body %v", f.csrBody)
	}
}

func TestImportSignedReplacesFirstCertificate(t *testing.T) {
	f, d := newFake(t)
	err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte("LEAF\n"), ChainPEM: []byte("CHAIN\n")})
	if err != nil {
		t.Fatal(err)
	}
	uri := f.replaceBody["CertificateUri"].(map[string]any)["@odata.id"]
	if uri != "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1" {
		t.Fatalf("wrong cert uri %v", uri)
	}
	if f.replaceBody["CertificateString"] != "LEAF\nCHAIN\n" || f.replaceBody["CertificateType"] != "PEM" {
		t.Fatalf("unexpected body %v", f.replaceBody)
	}
}

func TestBadCredentialsSurfaceMessage(t *testing.T) {
	_, d := newFake(t)
	d.cfg.Password = "wrong"
	_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "x"})
	if err == nil || !strings.Contains(err.Error(), "bad credentials") {
		t.Fatalf("expected credential error, got %v", err)
	}
}

func TestConfigFromEnvReportsMissing(t *testing.T) {
	t.Setenv(EnvURL, "")
	t.Setenv(EnvUsername, "")
	t.Setenv(EnvPassword, "")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), EnvURL) {
		t.Fatalf("expected missing-setting error, got %v", err)
	}
}
