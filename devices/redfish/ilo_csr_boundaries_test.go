package redfish

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

// HPE's HpeHttpsCert reference defines the GenerateCSR action and the resource's
// CertificateSigningRequest field:
// https://servermanagementportal.ext.hpe.com/docs/redfishservices/ilos/ilo6/ilo6_175/ilo6_hpe_resourcedefns175
func TestILOCSRDiscoveryAndRequestBoundaries(t *testing.T) {
	const managerPath = "/redfish/v1/Managers/1"
	const securityPath = managerPath + "/SecurityService"
	const certPath = securityPath + "/HttpsCert"
	const actionPath = certPath + "/Actions/HpeHttpsCert.GenerateCSR"
	const advertisedAction = actionPath + "/"
	const dns = "controller.example.test"
	makeCSR := func() []byte {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}
	oldCSR, freshCSR := makeCSR(), makeCSR()
	for _, tc := range []struct {
		mode, wantError string
		wantOps         []string
	}{
		{"missing security service", "no Oem.Hpe.Links.SecurityService", []string{"managers", "manager"}},
		{"missing certificate resource", "no HttpsCert link", []string{"managers", "manager", "security"}},
		{"rejected generation", "HTTP 403", []string{"managers", "manager", "security", "before", "generate advertised"}},
		{"unavailable poll", "HTTP 503", []string{"managers", "manager", "security", "before", "generate advertised", "poll"}},
		{"canceled poll after stale response", "", []string{"managers", "manager", "security", "before", "generate advertised", "poll", "poll"}},
		{"omitted target uses local fallback", "", []string{"managers", "manager", "security", "before", "generate fallback", "poll"}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var mu sync.Mutex
			var ops []string
			var reads int
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				send := func(value any) { _ = json.NewEncoder(w).Encode(value) }
				ref := func(path string) map[string]string { return map[string]string{"@odata.id": path} }
				switch r.Method + " " + r.URL.Path {
				case "GET /redfish/v1/Managers":
					ops = append(ops, "managers")
					send(map[string]any{"Members": []any{ref(managerPath)}})
				case "GET " + managerPath:
					ops = append(ops, "manager")
					oem := map[string]any{}
					if tc.mode != "missing security service" {
						oem["Hpe"] = map[string]any{"Links": map[string]any{"SecurityService": ref(securityPath)}}
					}
					send(map[string]any{"Oem": oem})
				case "GET " + securityPath:
					ops = append(ops, "security")
					links := map[string]any{}
					if tc.mode != "missing certificate resource" {
						links["HttpsCert"] = ref(certPath)
					}
					send(map[string]any{"Links": links})
				case "GET " + certPath:
					reads++
					if reads == 1 {
						ops = append(ops, "before")
						resource := map[string]any{"CertificateSigningRequest": string(oldCSR)}
						if tc.mode != "omitted target uses local fallback" {
							resource["Actions"] = map[string]any{"#HpeHttpsCert.GenerateCSR": map[string]string{"target": advertisedAction}}
						}
						send(resource)
						return
					}
					ops = append(ops, "poll")
					switch tc.mode {
					case "unavailable poll":
						w.WriteHeader(http.StatusServiceUnavailable)
					case "canceled poll after stale response":
						if reads == 2 {
							send(map[string]any{"CertificateSigningRequest": string(oldCSR)})
							return
						}
						cancel()
						<-r.Context().Done()
					default:
						send(map[string]any{"CertificateSigningRequest": string(freshCSR)})
					}
				case "POST " + actionPath, "POST " + advertisedAction:
					if r.URL.Path == actionPath {
						ops = append(ops, "generate fallback")
					} else {
						ops = append(ops, "generate advertised")
					}
					var body map[string]any
					if json.NewDecoder(r.Body).Decode(&body) != nil || body["CommonName"] != dns || body["IncludeIP"] != false {
						t.Error("unexpected CSR operation fields")
					}
					if tc.mode == "rejected generation" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					w.WriteHeader(http.StatusAccepted)
				default:
					t.Error("unexpected request; no import or reset is permitted")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, Username: "fixture-user", Password: "fixture-password", Vendor: "ilo", HTTPClient: srv.Client(), CSRWait: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			d.pollEvery = time.Millisecond
			got, err := d.GenerateCSR(ctx, certpush.CSRRequest{CommonName: dns})
			switch {
			case tc.wantError != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantError) || len(got) != 0 {
					t.Fatalf("expected %q and no CSR", tc.wantError)
				}
			case tc.mode == "canceled poll after stale response":
				if !errors.Is(err, context.Canceled) || len(got) != 0 {
					t.Fatal("canceling after the stale response did not stop the run without a CSR")
				}
			default:
				if err != nil || !bytes.Equal(got, freshCSR) {
					t.Fatalf("expected the fresh CSR: %v", err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(ops, tc.wantOps) {
				t.Fatalf("operations = %v, want %v", ops, tc.wantOps)
			}
		})
	}
}
