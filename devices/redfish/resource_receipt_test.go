package redfish

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/testcert"
)

// A complete 200/201 object is a receipt, not a claim of the served
// certificate or the validity of its optional resource metadata.
func TestCertificateResourceReceipt(t *testing.T) {
	leaf, chain, _ := testcert.Issued(false, "fixture.example.test")
	other, _, _ := testcert.Issued(false, "other.example.test")
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: chain}
	parsed, err := certpush.LeafFromPEM(leaf)
	if err != nil {
		t.Fatal(err)
	}
	const uri = "/redfish/v1/Managers/fixture/NetworkProtocol/HTTPS/Certificates/1"
	const sensitive = "fixture-opaque-response"
	for _, tc := range []struct {
		name      string
		status    int
		change    func(map[string]any, http.Header)
		rawChange func([]byte) []byte
		fallback  bool
		chainMode string
		want      bool
	}{
		{name: "matching resource", status: 200, want: true},
		{name: "created resource", status: 201, want: true},
		{name: "corrected leaf resource", status: 200, fallback: true, want: true},
		{name: "default PEM chain request leaf response", status: 200, chainMode: "legacy", want: true},
		{name: "advertised PEMchain split leaf response", status: 200, chainMode: "advertised", want: true},
		{name: "advertised PEMchain full response", status: 200, chainMode: "advertised", want: true, change: func(o map[string]any, _ http.Header) {
			o["CertificateType"] = "PEMchain"
			o["CertificateString"] = string(cert.FullChain())
		}},
		{name: "advertised PEMchain wrong leaf", status: 200, want: true, chainMode: "advertised", change: func(o map[string]any, _ http.Header) { o["CertificateString"] = string(other) }},
		{name: "advertised PEMchain wrong intermediate", status: 200, want: true, chainMode: "advertised", change: func(o map[string]any, _ http.Header) {
			o["CertificateType"] = "PEMchain"
			o["CertificateString"] = string(leaf) + string(other)
		}},
		{name: "missing location", status: 200, want: true, change: func(_ map[string]any, h http.Header) { h.Del("Location") }},
		{name: "changed location", status: 201, want: true, change: func(_ map[string]any, h http.Header) { h.Set("Location", uri+"0") }},
		{name: "multiple locations", status: 201, want: true, change: func(_ map[string]any, h http.Header) { h.Add("Location", uri) }},
		{name: "case conflicting locations", status: 201, want: true, change: func(_ map[string]any, h http.Header) { h["location"] = []string{uri + "2"} }},
		{name: "external location", status: 200, want: true, change: func(_ map[string]any, h http.Header) { h.Set("Location", "https://other.example.test"+uri) }},
		{name: "case conflicting identity", status: 200, change: func(o map[string]any, _ http.Header) { o["@ODATA.ID"] = uri }},
		{name: "duplicate identity", status: 200, rawChange: func(raw []byte) []byte { return append([]byte(`{"@odata.id":"`+uri+`",`), raw[1:]...) }},
		{name: "wrong id", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["Id"] = "2" }},
		{name: "wrong uri", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["@odata.id"] = uri + "2" }},
		{name: "wrong type", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["@odata.type"] = "#Task.v1_0_0.Task" }},
		{name: "wrong leaf", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["CertificateString"] = string(other) }},
		{name: "wrong corrected leaf", status: 200, want: true, fallback: true, change: func(o map[string]any, _ http.Header) { o["CertificateString"] = string(other) }},
		{name: "additional unexpected certificate", status: 200, want: true, change: func(o map[string]any, _ http.Header) {
			o["CertificateString"] = string(leaf) + string(other)
			o["CertificateType"] = "PEMchain"
		}},
		{name: "suffix junk", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["CertificateString"] = string(leaf) + sensitive }},
		{name: "prefix junk", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["CertificateString"] = sensitive + string(leaf) }},
		{name: "skipped malformed block", status: 200, want: true, change: func(o map[string]any, _ http.Header) {
			o["CertificateString"] = "-----BEGIN CERTIFICATE-----\ninvalid\n" + string(leaf)
		}},
		{name: "null certificate", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["CertificateString"] = nil }},
		{name: "unknown outer field", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["Status"] = sensitive }},
		{name: "contradictory error", status: 200, change: func(o map[string]any, _ http.Header) { o["error"] = map[string]any{"code": sensitive} }},
		{name: "contradictory annotation", status: 200, change: func(o map[string]any, _ http.Header) {
			o["Name"+"@Message.ExtendedInfo"] = []any{map[string]any{"Severity": "Warning"}}
		}},
		{name: "malformed metadata", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["KeyUsage"] = map[string]any{"extra": sensitive} }},
		{name: "unknown key usage", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["KeyUsage"] = []string{sensitive} }},
		{name: "reported KU and EKU match", status: 200, want: true, change: func(o map[string]any, _ http.Header) {
			o["KeyUsage"] = []string{"DigitalSignature", "ServerAuthentication"}
		}},
		{name: "reported KU subset", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["KeyUsage"] = []string{"DigitalSignature"} }},
		{name: "nullable usage entry", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["KeyUsage"] = []any{nil, "ServerAuthentication"} }},
		{name: "duplicated null usage", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["KeyUsage"] = []any{nil, nil} }},
		{name: "contradictory KU", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["KeyUsage"] = []string{"KeyCertSign"} }},
		{name: "contradictory EKU", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["KeyUsage"] = []string{"CodeSigning"} }},
		{name: "duplicated KU", status: 200, want: true, change: func(o map[string]any, _ http.Header) {
			o["KeyUsage"] = []string{"DigitalSignature", "DigitalSignature"}
		}},
		{name: "duplicated EKU", status: 200, want: true, change: func(o map[string]any, _ http.Header) {
			o["KeyUsage"] = []string{"ServerAuthentication", "ServerAuthentication"}
		}},
		{name: "certificate context", status: 200, want: true, change: func(o map[string]any, _ http.Header) {
			o["@odata.context"] = "/redfish/v1/$metadata#Certificate.Certificate"
			o["@odata.etag"] = `W/"fixture-tag"`
		}},
		{name: "wrong context", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["@odata.context"] = "/redfish/v1/$metadata#Task.Task" }},
		{name: "arbitrary context", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["@odata.context"] = sensitive }},
		{name: "arbitrary ETag", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["@odata.etag"] = sensitive }},
		{name: "wrong subject", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["Subject"] = map[string]any{"CommonName": sensitive} }},
		{name: "wrong organization", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["Issuer"] = map[string]any{"Organization": sensitive} }},
		{name: "wrong validity", status: 200, want: true, change: func(o map[string]any, _ http.Header) {
			o["ValidNotAfter"] = parsed.NotAfter.Add(time.Hour).Format(time.RFC3339)
		}},
		{name: "contradictory refusal", status: 400, chainMode: "legacy"},
		{name: "refusal missing location", status: 400, chainMode: "legacy", change: func(_ map[string]any, h http.Header) { h.Del("Location") }},
		{name: "refusal contradictory error", status: 400, chainMode: "legacy", change: func(o map[string]any, _ http.Header) { o["error"] = map[string]any{"code": sensitive} }},
		{name: "refusal wrong subject", status: 403, chainMode: "legacy", change: func(o map[string]any, _ http.Header) { o["Subject"] = map[string]any{"CommonName": sensitive} }},
		{name: "refusal wrong DER", status: 400, chainMode: "legacy", change: func(o map[string]any, _ http.Header) { o["CertificateString"] = string(other) }},
		{name: "refusal unknown metadata", status: 400, chainMode: "legacy", change: func(o map[string]any, _ http.Header) { o["Opaque"] = sensitive }},
		{name: "refusal wrong usage", status: 400, chainMode: "legacy", change: func(o map[string]any, _ http.Header) { o["KeyUsage"] = []string{"CodeSigning"} }},
		{name: "refusal minimal typed resource", status: 400, chainMode: "legacy", change: func(o map[string]any, h http.Header) {
			clear(o)
			h.Del("Location")
			o["@odata.type"] = "#Certificate.v1_0_0.Certificate"
		}},
		{name: "refusal minimal certificate string resource", status: 400, chainMode: "legacy", change: func(o map[string]any, h http.Header) { clear(o); h.Del("Location"); o["CertificateString"] = nil }},
		{name: "refusal minimal certificate URI resource", status: 400, chainMode: "legacy", change: func(o map[string]any, h http.Header) { clear(o); h.Del("Location"); o["@odata.id"] = uri }},
		{name: "corrected leaf contradictory refusal", status: 400, fallback: true, change: func(_ map[string]any, h http.Header) { h.Del("Location") }},
		// The Certificate resource example uses only public DMTF schema
		// fields and synthetic values. A complete receipt is not readback.
		// https://redfish.dmtf.org/schemas/v1/Certificate.v1_0_0.json
		{name: "plain resource with optional mismatched metadata", status: 200, want: true, change: func(o map[string]any, h http.Header) {
			delete(o, "@odata.context")
			delete(o, "@odata.etag")
			h.Del("Location")
			o["KeyUsage"] = []string{"CodeSigning"}
			o["Issuer"] = map[string]any{"Organization": sensitive}
			o["Subject"] = map[string]any{"CommonName": sensitive}
			o["ValidNotAfter"] = "2030-01-01T00:00:00Z"
			o["Oem"] = map[string]any{"fixture": sensitive}
		}},
		{name: "plain resource with failure code", status: 200, change: func(o map[string]any, h http.Header) {
			h.Del("Location")
			o["error"] = map[string]any{"code": "Base.1.8.GeneralError", "message": sensitive}
		}},
		{name: "resource with false success", status: 200, change: func(o map[string]any, _ http.Header) { o["success"] = false }},
		{name: "resource with numeric failure", status: 200, change: func(o map[string]any, _ http.Header) { o["status"] = 403 }},
		{name: "resource with optional health status", status: 200, want: true, change: func(o map[string]any, _ http.Header) { o["Status"] = map[string]any{"Health": "Warning"} }},
		{name: "203 resource", status: 203},
		{name: "205 resource", status: 205},
		{name: "206 resource", status: 206},
		{name: "async resource", status: 202},
		{name: "no content with a resource", status: 204},
		{name: "URI echo", status: 200, want: true, change: func(o map[string]any, _ http.Header) {
			clear(o)
			o["CertificateUri"] = map[string]any{"@odata.id": uri}
		}},
		{name: "unknown object", status: 200, want: true, change: func(o map[string]any, _ http.Header) { clear(o); o["success"] = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes, reads, resets, managerReads, infoReads := 0, 0, 0, 0, 0
			client := &http.Client{Transport: fallbackTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == "GET" && r.URL.Path == "/redfish/v1/CertificateService" {
					reads++
					body := `{}`
					if tc.chainMode == "advertised" {
						body = `{"Actions":{"#CertificateService.ReplaceCertificate":{"@Redfish.ActionInfo":"/redfish/v1/CertificateService/ReplaceCertificateActionInfo"}}}`
					}
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
				}
				if r.Method == "GET" && r.URL.Path == "/redfish/v1/CertificateService/ReplaceCertificateActionInfo" {
					infoReads++
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"Parameters":[{"Name":"CertificateType","AllowableValues":["PEMchain"]}]}`))}, nil
				}
				if r.Method == "GET" && r.URL.Path == "/redfish/v1/Managers" {
					managerReads++
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"Members":[{"@odata.id":"/redfish/v1/Managers/fixture"}]}`))}, nil
				}
				if r.Method == "GET" && r.URL.Path == "/redfish/v1/Managers/fixture" {
					managerReads++
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`))}, nil
				}
				if r.Method == "POST" && r.URL.Path == "/redfish/v1/Managers/fixture/Actions/Manager.Reset" {
					resets++
					return &http.Response{StatusCode: 204, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				if r.Method != "POST" || r.URL.Path != replaceTarget || r.GetBody != nil {
					t.Fatal("unexpected request or replayable write")
				}
				writes++
				var in struct {
					CertificateUri                     odataID
					CertificateType, CertificateString string
				}
				wantType := "PEM"
				if tc.chainMode == "advertised" {
					wantType = "PEMchain"
				}
				if json.NewDecoder(r.Body).Decode(&in) != nil || in.CertificateUri.ID != uri || in.CertificateType != wantType {
					t.Fatal("unexpected replacement request")
				}
				if tc.fallback && writes == 1 {
					if in.CertificateString != string(cert.FullChain()) {
						t.Fatal("initial chain absent")
					}
					return &http.Response{StatusCode: 400, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(syntheticFormatRefusal(in.CertificateString))))}, nil
				}
				wantPayload := string(leaf)
				if tc.chainMode != "" {
					wantPayload = string(cert.FullChain())
				}
				if in.CertificateString != wantPayload {
					t.Fatal("unexpected replacement payload")
				}
				h := http.Header{"Location": []string{uri}, "Content-Type": []string{"application/json"}}
				o := map[string]any{
					"@odata.type": "#Certificate.v1_0_0.Certificate", "@odata.id": uri, "Id": "1", "Name": "Certificate fixture",
					"Description": "Synthetic certificate", "CertificateType": "PEM", "CertificateString": string(leaf),
					"Subject": map[string]any{"CommonName": parsed.Subject.CommonName}, "Issuer": map[string]any{"CommonName": parsed.Issuer.CommonName},
					"ValidNotBefore": parsed.NotBefore.Format(time.RFC3339), "ValidNotAfter": parsed.NotAfter.Format(time.RFC3339), "KeyUsage": []string{"ServerAuthentication"},
				}
				if tc.change != nil {
					tc.change(o, h)
				}
				raw, e := json.Marshal(o)
				if e != nil {
					t.Fatal(e)
				}
				if tc.rawChange != nil {
					raw = tc.rawChange(raw)
				}
				return &http.Response{StatusCode: tc.status, Header: h, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
			})}
			d, e := New(Config{BaseURL: "https://fixture.example.test", CertURI: uri, HTTPClient: client, LeafOnly: !tc.fallback && tc.chainMode == "", Reset: "always"})
			if e != nil {
				t.Fatal(e)
			}
			e = d.ImportSigned(t.Context(), cert)
			wantWrites := 1
			if tc.fallback {
				wantWrites++
			}
			wantResets, wantManagerReads, wantInfoReads := 0, 0, 0
			if tc.want {
				wantResets, wantManagerReads = 1, 2
			}
			if tc.chainMode == "advertised" {
				wantInfoReads = 1
			}
			if (e == nil) != tc.want || errors.Is(e, certpush.ErrOutcomeUnknown) != !tc.want || writes != wantWrites || reads != 1 || resets != wantResets || managerReads != wantManagerReads || infoReads != wantInfoReads {
				t.Fatalf("outcome mismatch: %v; writes=%d reads=%d resets=%d manager reads=%d info reads=%d", e, writes, reads, resets, managerReads, infoReads)
			}
			if e != nil {
				if tc.status >= 400 {
					var reason interface{ CIReason() string }
					if !errors.As(e, &reason) || reason.CIReason() != "contradictory-refusal" {
						t.Fatal("wrong refusal diagnostic")
					}
				}
				for _, value := range []string{sensitive, uri, "-----BEGIN"} {
					if strings.Contains(e.Error(), value) || strings.Contains(devmsg.Safe(e), value) {
						t.Fatal("unsafe receipt diagnostic")
					}
				}
			}
		})
	}
}
