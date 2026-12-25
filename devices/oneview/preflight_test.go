package oneview

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
)

func TestCSRPreflightRejectsMissingManagementName(t *testing.T) {
	var requests atomic.Int32
	d := serverDevice(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	})
	pending := &x509.CertificateRequest{}
	d.pending = pending
	_, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{
		CommonName: "service.example.test", AlternativeNames: []string{"service.example.test", "127.0.0.1."},
	})
	if err == nil || !strings.Contains(err.Error(), "CERTPUSH_ONEVIEW_URL") ||
		strings.Contains(err.Error(), d.hostname) || requests.Load() != 0 || d.pending != pending {
		t.Fatalf("preflight must reject before login without replacing a pending CSR: %v", err)
	}
}

func TestCSRSendsCommonNameWithRequestedNames(t *testing.T) {
	csr, _ := csrAndCert(t, true)
	var requests, logouts atomic.Int32
	d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var in csrInput
		if r.Method != http.MethodPost || r.URL.Path != csrPath || json.NewDecoder(r.Body).Decode(&in) != nil ||
			in.SAN != "127.0.0.1,site.example.test" {
			t.Error("CSR request did not include both the management IP and common name")
		}
		_ = json.NewEncoder(w).Encode(pemData{csr})
	}, &logouts))
	if _, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{
		CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"},
	}); err != nil || requests.Load() != 1 || logouts.Load() != 1 || d.pending == nil {
		t.Fatalf("valid CSR was not created and retained: %v", err)
	}
}

func TestIncludesCSRName(t *testing.T) {
	for _, tt := range []struct {
		name, host string
		want       bool
	}{
		{"SWITCH.example.test.", "switch.example.test", true},
		{"*.example.test", "switch.example.test", false},
		{"2001:db8:0::1", "2001:db8::1", true},
		{"192.0.2.5.", "192.0.2.5", false},
		{"192.0.2.6", "192.0.2.5", false},
	} {
		if includesCSRName([]string{tt.name}, tt.host) != tt.want {
			t.Errorf("unexpected membership of %q in %q", tt.host, tt.name)
		}
	}
}
