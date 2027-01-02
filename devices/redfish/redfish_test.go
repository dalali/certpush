package redfish

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// fakeBMC serves the parts of the DMTF Redfish tree that the provider uses,
// shaped like the DMTF public-rackmount1 mockup (CertificateService with
// action targets and ActionInfo, Manager, ManagerNetworkProtocol), plus the
// HPE iLO HpeHttpsCert OEM resource when ilo is set.
type fakeBMC struct {
	mu sync.Mutex
	// Manager fields.
	model, firmware string
	// replaceTypes are the CertificateType AllowableValues in the
	// ReplaceCertificate ActionInfo.
	replaceTypes []string
	// rejectChain makes ReplaceCertificate answer 400 to more than one
	// certificate, like a strict reading of "PEM": "a single certificate".
	rejectChain bool
	// iDRAC modes are opt-in so the generic and other vendor fakes are unchanged.
	idracReplace, idracRejectReplace bool
	// ilo serves the HPE OEM tree; iloCSR is CertificateSigningRequest.
	ilo          bool
	iloCSR       string
	iloCSRAfter  int // GETs of HttpsCert after GenerateCSR before the new CSR shows
	iloResetting bool
	// failManager makes the manager resource answer 500.
	failManager bool
	// xccBadRequest selects a documented XCC ReplaceCertificate error.
	xccBadRequest bool
	// rejectChainCode is the status for a refused chain (default 400).
	rejectChainCode int
	// noCSR makes GenerateCSR answer without a CSRString.
	noCSR bool
	// iloStale keeps the old iLO CSR on show for this many reads after
	// GenerateCSR, before the new one.
	iloStale  int
	iloOldCSR string

	csrBody       map[string]any
	replaceBodies []map[string]any
	resetBody     map[string]any
	iloGenBody    map[string]any
	iloImport     map[string]any
	paths         []string
}

const (
	csrTarget     = "/redfish/v1/CertificateService/Actions/CertificateService.GenerateCSR"
	replaceTarget = "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate"
)

func (f *fakeBMC) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	js := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	handle := func(path string, h http.HandlerFunc) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.paths = append(f.paths, r.Method+" "+r.URL.Path)
			if u, p, ok := r.BasicAuth(); !ok || u != "root" || p != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				js(w, map[string]any{"error": map[string]any{"message": "bad credentials"}})
				return
			}
			h(w, r)
		})
	}
	handle("/redfish/v1/CertificateService", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{
			"@odata.id": "/redfish/v1/CertificateService",
			"Actions": map[string]any{
				"#CertificateService.GenerateCSR": map[string]any{
					"target":              csrTarget,
					"@Redfish.ActionInfo": "/redfish/v1/CertificateService/GenerateCSRActionInfo",
				},
				"#CertificateService.ReplaceCertificate": map[string]any{
					"target":              replaceTarget,
					"@Redfish.ActionInfo": "/redfish/v1/CertificateService/ReplaceCertificateActionInfo",
				},
			},
		})
	})
	handle("/redfish/v1/CertificateService/ReplaceCertificateActionInfo", func(w http.ResponseWriter, r *http.Request) {
		types := f.replaceTypes
		if types == nil {
			types = []string{"PEM"}
		}
		js(w, map[string]any{"Parameters": []any{
			map[string]any{"Name": "CertificateString", "Required": true, "DataType": "String"},
			map[string]any{"Name": "CertificateType", "Required": true, "DataType": "String", "AllowableValues": types},
			map[string]any{"Name": "CertificateUri", "Required": true, "DataType": "Object"},
		}})
	})
	handle("/redfish/v1/Managers", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"Members": []any{map[string]string{"@odata.id": "/redfish/v1/Managers/1"}}})
	})
	handle("/redfish/v1/Managers/1", func(w http.ResponseWriter, r *http.Request) {
		if f.failManager {
			w.WriteHeader(http.StatusInternalServerError)
			js(w, map[string]any{"error": map[string]any{"message": "manager unavailable"}})
			return
		}
		m := map[string]any{
			"@odata.id":       "/redfish/v1/Managers/1",
			"Model":           f.model,
			"FirmwareVersion": f.firmware,
			"NetworkProtocol": map[string]string{"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol"},
			"Actions": map[string]any{"#Manager.Reset": map[string]any{
				"target": "/redfish/v1/Managers/1/Actions/Manager.Reset"}},
		}
		if f.ilo {
			m["Oem"] = map[string]any{"Hpe": map[string]any{"Links": map[string]any{
				"SecurityService": map[string]string{"@odata.id": "/redfish/v1/Managers/1/SecurityService/"}}}}
		}
		js(w, m)
	})
	handle("/redfish/v1/Managers/1/NetworkProtocol", func(w http.ResponseWriter, r *http.Request) {
		if f.ilo {
			// iLO 5 and 6: no HTTPS.Certificates in ManagerNetworkProtocol.
			js(w, map[string]any{"HTTPS": map[string]any{"Port": 443, "ProtocolEnabled": true}})
			return
		}
		js(w, map[string]any{"HTTPS": map[string]any{"Port": 443, "ProtocolEnabled": true,
			"Certificates": map[string]string{"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates"}}})
	})
	handle("/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"Members": []any{map[string]string{"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1"}}})
	})
	handle(csrTarget, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("GenerateCSR method %s", r.Method)
		}
		_ = json.NewDecoder(r.Body).Decode(&f.csrBody)
		if f.noCSR {
			js(w, map[string]any{"CertificateCollection": map[string]string{"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates"}})
			return
		}
		js(w, map[string]any{
			"CertificateCollection": map[string]string{"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates"},
			"CSRString":             "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n"})
	})
	handle(replaceTarget, func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.replaceBodies = append(f.replaceBodies, b)
		if f.idracReplace {
			// Dell iDRAC-Redfish-Scripting: ReplaceCertificateREDFISH.py
			// accepts HTTP 200 or 202 for the certificate replacement.
			if f.idracRejectReplace {
				// Dell's RESTful Server Configuration with iDRAC RESTful API
				// describes detailed failures in the Redfish ExtendedInfo field.
				w.WriteHeader(http.StatusBadRequest)
				js(w, map[string]any{"error": map[string]any{"message": "error",
					"@Message.ExtendedInfo": []any{map[string]string{"Message": "fake: certificate format not accepted"}}}})
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if f.xccBadRequest {
			// Lenovo XCC REST API "POST – Replace Certificate" lists HTTP
			// 400 BadRequest; the guide's Lenovo Extended Registries section
			// specifies the ExtendedError registry for detailed messages.
			w.WriteHeader(http.StatusBadRequest)
			js(w, map[string]any{"error": map[string]any{
				"code":    "Base.1.8.GeneralError",
				"message": "fake: something went wrong",
				"@Message.ExtendedInfo": []map[string]string{{
					"MessageId": "ExtendedError.1.2.BadRequest",
					"Message":   xccBadRequestMessage,
				}},
			}})
			return
		}
		s, _ := b["CertificateString"].(string)
		if f.rejectChain && strings.Count(s, "BEGIN CERTIFICATE") > 1 {
			code := f.rejectChainCode
			if code == 0 {
				code = http.StatusBadRequest
			}
			w.WriteHeader(code)
			if code == http.StatusBadRequest {
				_, _ = w.Write(syntheticFormatRefusal(s))
			} else {
				js(w, map[string]any{"error": map[string]any{"message": "fixture generic failure"}})
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handle("/redfish/v1/Managers/1/Actions/Manager.Reset", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&f.resetBody)
		w.WriteHeader(http.StatusNoContent)
	})
	// HPE iLO OEM tree, as in HPE's iLO 5/6/7 resource definitions.
	handle("/redfish/v1/Managers/1/SecurityService/", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"Links": map[string]any{
			"HttpsCert": map[string]string{"@odata.id": "/redfish/v1/Managers/1/SecurityService/HttpsCert/"}}})
	})
	handle("/redfish/v1/Managers/1/SecurityService/HttpsCert/", func(w http.ResponseWriter, r *http.Request) {
		// The HpeHttpsCert property is nullable until the CSR is ready.
		var csr any = f.iloCSR
		if f.iloGenBody != nil && f.iloCSRAfter > 0 {
			f.iloCSRAfter--
			csr = nil
		} else if f.iloGenBody != nil && f.iloStale > 0 {
			f.iloStale--
			csr = f.iloOldCSR
		}
		js(w, map[string]any{
			"@odata.type":               "#HpeHttpsCert.v2_0_0.HpeHttpsCert",
			"CertificateSigningRequest": csr,
			"Actions": map[string]any{
				"#HpeHttpsCert.GenerateCSR": map[string]string{
					"target": "/redfish/v1/Managers/1/SecurityService/HttpsCert/Actions/HpeHttpsCert.GenerateCSR/"},
				"#HpeHttpsCert.ImportCertificate": map[string]string{
					"target": "/redfish/v1/Managers/1/SecurityService/HttpsCert/Actions/HpeHttpsCert.ImportCertificate/"},
			},
		})
	})
	handle("/redfish/v1/Managers/1/SecurityService/HttpsCert/Actions/HpeHttpsCert.GenerateCSR/", func(w http.ResponseWriter, r *http.Request) {
		// HPE iLO 5 message registry: GeneratingCertificate means the
		// client must wait for CertificateSigningRequest on HpeHttpsCert.
		if r.Method != http.MethodPost {
			t.Errorf("iLO GenerateCSR method %s", r.Method)
		}
		_ = json.NewDecoder(r.Body).Decode(&f.iloGenBody)
		f.iloOldCSR = f.iloCSR
		f.iloCSR = "-----BEGIN CERTIFICATE REQUEST-----\nNEW\n-----END CERTIFICATE REQUEST-----\n"
		js(w, map[string]any{"error": map[string]any{"@Message.ExtendedInfo": []any{map[string]string{"MessageId": "iLO.2.15.GeneratingCertificate"}}}})
	})
	handle("/redfish/v1/Managers/1/SecurityService/HttpsCert/Actions/HpeHttpsCert.ImportCertificate/", func(w http.ResponseWriter, r *http.Request) {
		// HPE iLO 5 registry: ImportCertSuccessfuliLOResetinProgress
		// confirms the import; it does not require a separate reset request.
		if r.Method != http.MethodPost {
			t.Errorf("iLO ImportCertificate method %s", r.Method)
		}
		_ = json.NewDecoder(r.Body).Decode(&f.iloImport)
		f.iloResetting = true
		js(w, map[string]any{"error": map[string]any{"@Message.ExtendedInfo": []any{map[string]string{"MessageId": "iLO.2.15.ImportCertSuccessfuliLOResetinProgress"}}}})
	})
	return mux
}

func newFakeCfg(t *testing.T, f *fakeBMC, cfg Config) *Device {
	srv := httptest.NewTLSServer(f.handler(t))
	t.Cleanup(srv.Close)
	cfg.BaseURL, cfg.Username, cfg.Password, cfg.Insecure = srv.URL, "root", "secret", true
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.pollEvery = time.Millisecond
	return d
}

func newFake(t *testing.T) (*fakeBMC, *Device) {
	f := &fakeBMC{}
	return f, newFakeCfg(t, f, Config{})
}

const (
	leafPEM  = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n"
	chainPEM = "-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----\n"
)

var testCert = certpush.Certificate{CertPEM: []byte(leafPEM), ChainPEM: []byte(chainPEM)}

func TestGenerateCSRDiscoversCollection(t *testing.T) {
	f, d := newFake(t)
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "bmc01.example.com", AlternativeNames: []string{"bmc01.example.com", "bmc01"}})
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
	// Generic Redfish keeps the DMTF array of names.
	if alt := f.csrBody["AlternativeNames"].([]any); len(alt) != 2 {
		t.Fatalf("alternative names %v", alt)
	}
}

func TestImportSignedReplacesFirstCertificate(t *testing.T) {
	f, d := newFake(t)
	if err := d.ImportSigned(context.Background(), testCert); err != nil {
		t.Fatal(err)
	}
	if len(f.replaceBodies) != 1 {
		t.Fatalf("replace calls %d", len(f.replaceBodies))
	}
	b := f.replaceBodies[0]
	uri := b["CertificateUri"].(map[string]any)["@odata.id"]
	if uri != "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1" {
		t.Fatalf("wrong cert uri %v", uri)
	}
	if b["CertificateString"] != leafPEM+chainPEM || b["CertificateType"] != "PEM" {
		t.Fatalf("unexpected body %v", b)
	}
	if f.resetBody != nil {
		t.Fatal("generic Redfish must not reset the BMC by default")
	}
}

func TestImportSignedUsesPEMchainWhenListed(t *testing.T) {
	f := &fakeBMC{replaceTypes: []string{"PEM", "PEMchain"}}
	d := newFakeCfg(t, f, Config{})
	if err := d.ImportSigned(context.Background(), testCert); err != nil {
		t.Fatal(err)
	}
	b := f.replaceBodies[0]
	if b["CertificateType"] != "PEMchain" || b["CertificateString"] != leafPEM+chainPEM {
		t.Fatalf("unexpected body %v", b)
	}
}

func TestImportSignedFallsBackToLeafWhenChainRejected(t *testing.T) {
	f := &fakeBMC{rejectChain: true}
	d := newFakeCfg(t, f, Config{})
	if err := d.ImportSigned(context.Background(), testCert); err != nil {
		t.Fatal(err)
	}
	if len(f.replaceBodies) != 2 || f.replaceBodies[1]["CertificateString"] != leafPEM || f.replaceBodies[1]["CertificateType"] != "PEM" {
		t.Fatalf("expected a retry with the leaf alone, got %v", f.replaceBodies)
	}
}

func TestIDRACJoinsAlternativeNames(t *testing.T) {
	// Dell PowerEdge KB 000197810 documents the action. Dell Community
	// thread 647f9b29f4ccf8a8deefd9d2 reports that the comma-joined
	// entry preserves additional SANs on firmware that reads only the first entry.
	f := &fakeBMC{model: "16G Monolithic", firmware: "7.10.30.00"}
	d := newFakeCfg(t, f, Config{Vendor: "idrac"})
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "idrac01.example.com", AlternativeNames: []string{"idrac01.example.com", "idrac01"}}); err != nil {
		t.Fatal(err)
	}
	alt := f.csrBody["AlternativeNames"].([]any)
	if len(alt) != 1 || alt[0] != "idrac01.example.com,idrac01" {
		t.Fatalf("iDRAC alternative names %v", alt)
	}
	if _, ok := f.csrBody["CertificateCollection"].(map[string]any); !ok {
		t.Fatalf("iDRAC9 7.x takes an @odata.id object, got %v", f.csrBody["CertificateCollection"])
	}
}

func TestIDRACOldFirmwareStringLinksAndReset(t *testing.T) {
	for _, tc := range []struct {
		model, fw          string
		stringLinks, reset bool
	}{
		{"14G Monolithic", "4.40.00.00", true, true},
		{"14G Monolithic", "5.00.00.00", true, true},
		{"15G Monolithic", "5.00.10.20", false, true},
		{"15G Monolithic", "5.10.10.00", false, false},
		{"13G Monolithic", "2.83.83.83", true, true},
		{"12G Monolithic", "", true, true},
		{"13G Monolithic", "unavailable", true, true},
		{"14G Monolithic", "", false, false},
		{"15G Monolithic", "unavailable", false, false},
		{"14G Monolithic", "-1.0", false, false},
		{"13G Monolithic", "+1.0", true, true},
		{"", "unavailable", false, false},
		{"17G Monolithic", "1.20.25.00", false, false},
		{"", "4.00.00.00", true, true},
	} {
		f := &fakeBMC{model: tc.model, firmware: tc.fw}
		d := newFakeCfg(t, f, Config{Vendor: "idrac"})
		if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "idrac01"}); err != nil {
			t.Fatal(err)
		}
		if err := d.ImportSigned(context.Background(), testCert); err != nil {
			t.Fatal(err)
		}
		_, collIsString := f.csrBody["CertificateCollection"].(string)
		_, uriIsString := f.replaceBodies[0]["CertificateUri"].(string)
		if collIsString != tc.stringLinks || uriIsString != tc.stringLinks {
			t.Errorf("%s %s: string links = %v/%v, want %v", tc.model, tc.fw, collIsString, uriIsString, tc.stringLinks)
		}
		if (f.resetBody != nil) != tc.reset {
			t.Errorf("%s %s: reset = %v, want %v", tc.model, tc.fw, f.resetBody != nil, tc.reset)
		}
		if tc.reset && f.resetBody["ResetType"] != "GracefulRestart" {
			t.Errorf("reset body %v", f.resetBody)
		}
	}
}

func TestIDRACReplacementAndRestart(t *testing.T) {
	// Dell PowerEdge KB 000197810 documents GenerateCSR; Dell's
	// ReplaceCertificateREDFISH.py documents PEM, the string URI on this
	// firmware, and a graceful Manager.Reset after successful replacement.
	f := &fakeBMC{model: "14G Monolithic", firmware: "5.00.00.00", idracReplace: true}
	d := newFakeCfg(t, f, Config{Vendor: "idrac"})
	ctx := context.Background()
	if err := d.ImportSigned(ctx, certpush.Certificate{CertPEM: []byte(leafPEM)}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	if len(f.replaceBodies) != 1 || f.replaceBodies[0]["CertificateString"] != leafPEM ||
		f.replaceBodies[0]["CertificateType"] != "PEM" ||
		f.replaceBodies[0]["CertificateUri"] != "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1" ||
		f.resetBody["ResetType"] != "GracefulRestart" {
		t.Errorf("replace body %v; reset body %v", f.replaceBodies, f.resetBody)
	}
	f.mu.Unlock()
}

func TestIDRACReplacementReportsExtendedInfo(t *testing.T) {
	f := &fakeBMC{model: "14G Monolithic", firmware: "5.00.00.00", idracReplace: true, idracRejectReplace: true}
	d := newFakeCfg(t, f, Config{Vendor: "idrac"})
	err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM)})
	if !isStatus(err, http.StatusBadRequest) || !strings.Contains(err.Error(), "replace certificate") || strings.Contains(err.Error(), "fake: certificate format not accepted") {
		t.Fatalf("replace error %v; want HTTP 400 without the device message", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.replaceBodies) != 1 || f.resetBody != nil {
		t.Fatalf("failed replacement should not trigger a reset: replace %v, reset %v", f.replaceBodies, f.resetBody)
	}
}

const xccBadRequestMessage = "fake: bad request body"

func TestXCCInstallsAndServesNewLeafAfterRestart(t *testing.T) {
	// Lenovo XCC REST API: "POST – Generate CSR", "POST – Replace
	// Certificate", and "GET – BMC management properties". Model the
	// queue's delayed-activation case without asserting every XCC needs a reset.
	f := &fakeBMC{model: "Lenovo XClarity Controller"}
	const name = "xcc.example.test"
	makePair := func() (tls.Certificate, []byte) {
		t.Helper()
		certPEM, keyPEM := testcert.SelfSigned(name)
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair, certPEM
	}
	oldTLS, oldPEM := makePair()
	newTLS, newPEM := makePair()
	srv := httptest.NewUnstartedServer(f.handler(t))
	srv.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.replaceBodies) == 1 && f.resetBody["ResetType"] == "GracefulRestart" {
			return &newTLS, nil
		}
		return &oldTLS, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, Username: "root", Password: "secret",
		Vendor: "xcc", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	csr, err := d.GenerateCSR(ctx, certpush.CSRRequest{CommonName: name, AlternativeNames: []string{name, "xcc-alt.example.test"}})
	if err != nil || !strings.Contains(string(csr), "CERTIFICATE REQUEST") {
		t.Fatalf("XCC GenerateCSR = %q, %v", csr, err)
	}
	f.mu.Lock()
	coll, _ := f.csrBody["CertificateCollection"].(map[string]any)
	names, _ := f.csrBody["AlternativeNames"].([]any)
	f.mu.Unlock()
	const certCollection = "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates"
	if coll["@odata.id"] != certCollection || len(names) != 2 || names[0] != name || names[1] != "xcc-alt.example.test" {
		t.Fatalf("XCC CSR collection %v and names %v", coll, names)
	}
	if err := d.ImportSigned(ctx, certpush.Certificate{CertPEM: newPEM}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	if len(f.replaceBodies) != 1 {
		f.mu.Unlock()
		t.Fatalf("XCC replace bodies: %v", f.replaceBodies)
	}
	body := f.replaceBodies[0]
	f.mu.Unlock()
	uri, _ := body["CertificateUri"].(map[string]any)
	if uri["@odata.id"] != certCollection+"/1" || body["CertificateType"] != "PEM" || body["CertificateString"] != string(newPEM) {
		t.Fatal("XCC ReplaceCertificate did not use the documented URI and PEM fields")
	}
	assertServed := func(wantPEM []byte) {
		t.Helper()
		want, err := certpush.LeafFromPEM(wantPEM)
		if err != nil {
			t.Fatal(err)
		}
		got, err := certpush.Served(ctx, d.Address(), name)
		if err != nil {
			t.Fatal(err)
		}
		if certpush.Fingerprint(got) != certpush.Fingerprint(want) {
			t.Fatalf("XCC served fingerprint %s, want %s", certpush.Fingerprint(got), certpush.Fingerprint(want))
		}
	}
	assertServed(oldPEM)
	if err := d.ResetForNewCertificate(ctx); err != nil {
		t.Fatal(err)
	}
	assertServed(newPEM)
}

func TestXCCReplaceReportsExtendedError(t *testing.T) {
	f := &fakeBMC{model: "Lenovo XClarity Controller", xccBadRequest: true}
	d := newFakeCfg(t, f, Config{Vendor: "xcc"})
	err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM)})
	if !isStatus(err, http.StatusBadRequest) || !strings.Contains(err.Error(), "replace certificate") || strings.Contains(err.Error(), xccBadRequestMessage) {
		t.Fatalf("XCC replace error = %v; want status 400 without the device message", err)
	}
}

func TestResetSetting(t *testing.T) {
	f := &fakeBMC{model: "14G Monolithic", firmware: "4.40.00.00"}
	d := newFakeCfg(t, f, Config{Vendor: "idrac", Reset: "never"})
	if err := d.ImportSigned(context.Background(), testCert); err != nil {
		t.Fatal(err)
	}
	if f.resetBody != nil {
		t.Fatal("reset sent with Reset=never")
	}
	f = &fakeBMC{}
	d = newFakeCfg(t, f, Config{Vendor: "supermicro", Reset: "always"})
	if err := d.ImportSigned(context.Background(), testCert); err != nil {
		t.Fatal(err)
	}
	if f.resetBody == nil {
		t.Fatal("no reset with Reset=always")
	}
	if _, err := New(Config{BaseURL: "https://bmc", Reset: "sometimes"}); err == nil {
		t.Fatal("expected an error for a bad reset value")
	}
}

func TestILOUsesHpeHttpsCert(t *testing.T) {
	f := &fakeBMC{ilo: true, iloCSR: "-----BEGIN CERTIFICATE REQUEST-----\nOLD\n-----END CERTIFICATE REQUEST-----\n", iloCSRAfter: 2}
	d := newFakeCfg(t, f, Config{Vendor: "ilo"})
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ilo01.example.com", AlternativeNames: []string{"ilo01.example.com"}, Organization: "Example"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(csr), "NEW") {
		t.Fatalf("got the old CSR or none: %q", csr)
	}
	const certResource = "/redfish/v1/Managers/1/SecurityService/HttpsCert/"
	const generateAction = "POST " + certResource + "Actions/HpeHttpsCert.GenerateCSR/"
	started := false
	polls := 0
	for _, path := range f.paths {
		if path == generateAction {
			if started {
				t.Fatal("iLO GenerateCSR was sent more than once")
			}
			started = true
		}
		if started && path == "GET "+certResource {
			polls++
		}
	}
	if polls != 3 {
		t.Fatalf("iLO CSR polling: got %d reads, want two pending reads and one ready read", polls)
	}
	g := f.iloGenBody
	if g["Action"] != "HpeHttpsCert.GenerateCSR" || g["CommonName"] != "ilo01.example.com" || g["OrgName"] != "Example" || g["IncludeIP"] != false {
		t.Fatalf("GenerateCSR body %v", g)
	}
	if err := d.ImportSigned(context.Background(), testCert); err != nil {
		t.Fatal(err)
	}
	if f.iloImport["Action"] != "HpeHttpsCert.ImportCertificate" || f.iloImport["Certificate"] != leafPEM {
		t.Fatalf("ImportCertificate body %v", f.iloImport)
	}
	if !f.iloResetting || f.resetBody != nil {
		t.Fatalf("iLO import should initiate its own reset, separate reset body: %v", f.resetBody)
	}
	for _, p := range f.paths {
		if strings.Contains(p, "CertificateService") {
			t.Fatalf("iLO must not use the standard CertificateService: %v", f.paths)
		}
	}
}

func TestILORejectsExtraNames(t *testing.T) {
	f := &fakeBMC{ilo: true}
	d := newFakeCfg(t, f, Config{Vendor: "ilo"})
	_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ilo01.example.com", AlternativeNames: []string{"ilo01.example.com", "ilo01"}})
	if err == nil || !strings.Contains(err.Error(), "alternative names") {
		t.Fatalf("got %v", err)
	}
	if f.iloGenBody != nil {
		t.Fatal("GenerateCSR was sent")
	}
}

func TestILOCSRTimeout(t *testing.T) {
	f := &fakeBMC{ilo: true, iloCSRAfter: 1 << 30}
	d := newFakeCfg(t, f, Config{Vendor: "ilo", CSRWait: 20 * time.Millisecond})
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ilo01"}); err == nil || !strings.Contains(err.Error(), "no new CSR") {
		t.Fatalf("got %v", err)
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

// bundleCert is what the CLI and legoflow pass: leaf and intermediates all in
// CertPEM, ChainPEM empty.
var bundleCert = certpush.Certificate{CertPEM: []byte(leafPEM + chainPEM)}

func TestImportSignedSplitsBundleInCertPEM(t *testing.T) {
	// Leaf-alone retry on 400 must work for a bundle in CertPEM too.
	f := &fakeBMC{rejectChain: true}
	d := newFakeCfg(t, f, Config{})
	if err := d.ImportSigned(context.Background(), bundleCert); err != nil {
		t.Fatal(err)
	}
	if len(f.replaceBodies) != 2 || f.replaceBodies[0]["CertificateString"] != leafPEM+chainPEM ||
		f.replaceBodies[1]["CertificateString"] != leafPEM {
		t.Fatalf("expected chain then leaf alone, got %v", f.replaceBodies)
	}

	// PEMchain is used for a bundle in CertPEM where the service lists it.
	f = &fakeBMC{replaceTypes: []string{"PEM", "PEMchain"}}
	d = newFakeCfg(t, f, Config{})
	if err := d.ImportSigned(context.Background(), bundleCert); err != nil {
		t.Fatal(err)
	}
	if b := f.replaceBodies[0]; b["CertificateType"] != "PEMchain" || b["CertificateString"] != leafPEM+chainPEM {
		t.Fatalf("unexpected body %v", b)
	}

	// iLO takes one certificate: the leaf alone.
	f = &fakeBMC{ilo: true}
	d = newFakeCfg(t, f, Config{Vendor: "ilo"})
	if err := d.ImportSigned(context.Background(), bundleCert); err != nil {
		t.Fatal(err)
	}
	if f.iloImport["Certificate"] != leafPEM {
		t.Fatalf("iLO got %q, want the leaf alone", f.iloImport["Certificate"])
	}
}

func TestIDRACAutoResetReportsManagerReadError(t *testing.T) {
	f := &fakeBMC{failManager: true}
	d := newFakeCfg(t, f, Config{Vendor: "idrac", CertURI: "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1"})
	err := d.ImportSigned(context.Background(), testCert)
	if err == nil || !strings.Contains(err.Error(), "certificate installed") || !strings.Contains(err.Error(), "manager unavailable") {
		t.Fatalf("want an error about the manager read, got %v", err)
	}
	if len(f.replaceBodies) != 1 {
		t.Fatalf("certificate should still be replaced once, got %d", len(f.replaceBodies))
	}
}

func TestResetForNewCertificate(t *testing.T) {
	for _, vendor := range []string{"idrac", "ilo"} {
		f := &fakeBMC{ilo: vendor == "ilo", model: "14G Monolithic", firmware: "7.10.30.00"}
		d := newFakeCfg(t, f, Config{Vendor: vendor})
		if err := d.ResetForNewCertificate(context.Background()); err != nil {
			t.Fatalf("%s: %v", vendor, err)
		}
		if f.resetBody == nil || f.resetBody["ResetType"] != "GracefulRestart" {
			t.Fatalf("%s: reset body %v", vendor, f.resetBody)
		}
	}
	f := &fakeBMC{}
	d := newFakeCfg(t, f, Config{Vendor: "idrac", Reset: "never"})
	if err := d.ResetForNewCertificate(context.Background()); !errors.Is(err, certpush.ErrNotSupported) || f.resetBody != nil {
		t.Fatalf("Reset=never: got %v, body %v", err, f.resetBody)
	}
}

func TestExtractMessageShortensDeviceText(t *testing.T) {
	for _, body := range []string{
		`{"error":{"message":"bad -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}}`,
		`{"error":{"@Message.ExtendedInfo":[{"Message":"bad -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}]}}`,
		"bad -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
	} {
		if got := extractMessage([]byte(body)); got != "bad [PEM removed]" {
			t.Errorf("extractMessage(%q) = %q", body, got)
		}
	}
}

// iLO can show the CSR from before for a while after GenerateCSR; certpush
// waits for a new one instead of taking the old one.
func TestILOWaitsForNewCSR(t *testing.T) {
	f := &fakeBMC{ilo: true, iloCSR: "-----BEGIN CERTIFICATE REQUEST-----\nOLD\n-----END CERTIFICATE REQUEST-----\n", iloStale: 2}
	d := newFakeCfg(t, f, Config{Vendor: "ilo"})
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ilo01.example.com"})
	if err != nil || !strings.Contains(string(csr), "NEW") {
		t.Fatalf("got %q, %v", csr, err)
	}
}

// The leaf-only retry is for a BMC that refuses the chain with HTTP 400;
// any other refusal stops the import.
func TestLeafRetryOnlyAfterBadRequest(t *testing.T) {
	f := &fakeBMC{rejectChain: true, rejectChainCode: http.StatusInternalServerError}
	d := newFakeCfg(t, f, Config{})
	if err := d.ImportSigned(context.Background(), testCert); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("got %v", err)
	}
	if len(f.replaceBodies) != 1 {
		t.Fatalf("%d attempts, want 1", len(f.replaceBodies))
	}
}

// A GenerateCSR answer without a CSR is refused.
func TestGenerateCSRAnswerWithoutCSR(t *testing.T) {
	f := &fakeBMC{noCSR: true}
	d := newFakeCfg(t, f, Config{})
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "bmc01.example.com"}); err == nil || !strings.Contains(err.Error(), "no CSR") {
		t.Fatalf("got %v", err)
	}
}

// The BMC's certificate is checked unless Insecure is set.
func TestTLSCheckedUnlessInsecure(t *testing.T) {
	srv := httptest.NewTLSServer((&fakeBMC{}).handler(t))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "root", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "bmc01.example.com"}); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("an unchecked certificate was accepted: %v", err)
	}
}

func TestLeafOnlyConfigOptIn(t *testing.T) {
	t.Setenv(EnvURL, "https://bmc.example.test")
	t.Setenv(EnvUsername, "fixture")
	t.Setenv(EnvPassword, "fixture")
	for _, tc := range []struct {
		raw           string
		want, invalid bool
	}{
		{"", false, false}, {"false", false, false}, {"true", true, false}, {"fixture-private", false, true},
	} {
		t.Setenv(EnvLeafOnly, tc.raw)
		c, err := ConfigFromEnv()
		if (err != nil) != tc.invalid || c.LeafOnly != tc.want {
			t.Fatal("invalid leaf-only config result")
		}
		if err != nil && strings.Contains(err.Error(), tc.raw) {
			t.Fatal("invalid value leaked")
		}
	}
	f := &fakeBMC{replaceTypes: []string{"PEM", "PEMchain"}}
	d := newFakeCfg(t, f, Config{LeafOnly: true})
	if err := d.ImportSigned(t.Context(), bundleCert); err != nil {
		t.Fatal(err)
	}
	if len(f.replaceBodies) != 1 || f.replaceBodies[0]["CertificateString"] != leafPEM || f.replaceBodies[0]["CertificateType"] != "PEM" {
		t.Fatal("opt-in must override advertised PEMchain with one leaf dispatch")
	}
}
