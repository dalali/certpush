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

func TestSupermicroUsesStandardCertificateService(t *testing.T) {
	// Supermicro Redfish User Guide, Certificate Service:
	// GenerateCSR and ReplaceCertificate use the standard actions and
	// object-valued links to the HTTPS certificate collection and member.
	f := &fakeBMC{model: "Supermicro"}
	d := newFakeCfg(t, f, Config{Vendor: "supermicro"})
	ctx := context.Background()
	const collection = "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates"
	const name = "bmc.example.test"
	csr, err := d.GenerateCSR(ctx, certpush.CSRRequest{CommonName: name})
	if err != nil || !strings.Contains(string(csr), "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("Supermicro CSR = %q, %v", csr, err)
	}
	if err := d.ImportSigned(ctx, certpush.Certificate{CertPEM: []byte(leafPEM)}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	coll, _ := f.csrBody["CertificateCollection"].(map[string]any)
	if coll["@odata.id"] != collection || f.csrBody["CommonName"] != name {
		t.Fatalf("Supermicro GenerateCSR body: %v", f.csrBody)
	}
	if len(f.replaceBodies) != 1 {
		t.Fatalf("Supermicro ReplaceCertificate calls: %d; want 1", len(f.replaceBodies))
	}
	replace := f.replaceBodies[0]
	uri, _ := replace["CertificateUri"].(map[string]any)
	if uri["@odata.id"] != collection+"/1" || replace["CertificateType"] != "PEM" ||
		replace["CertificateString"] != leafPEM {
		t.Fatalf("Supermicro ReplaceCertificate body: %v", replace)
	}
	if f.resetBody != nil {
		t.Fatalf("unexpected automatic reset: %v", f.resetBody)
	}
}

func TestSupermicroMissingCertificateServiceReports404(t *testing.T) {
	f := &fakeBMC{model: "Supermicro"}
	normal := f.handler(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/redfish/v1/CertificateService") {
			normal.ServeHTTP(w, r)
			return
		}
		// DMTF DSP0266: a URI for a resource not implemented by the
		// firmware returns HTTP 404. This is a synthetic firmware case.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]string{
				"code":    "Base.1.18.ResourceMissingAtURI",
				"message": "The CertificateService resource is not present.",
			},
		})
	}))
	t.Cleanup(srv.Close)
	d, err := New(Config{Vendor: "supermicro", BaseURL: srv.URL, Username: "root", Password: "secret", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "bmc.example.test"})
	if !isStatus(err, http.StatusNotFound) || !strings.Contains(err.Error(), "CertificateService resource is not present") {
		t.Fatalf("Supermicro missing service: %v; want 404 with an actionable error", err)
	}
}
