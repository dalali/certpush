package redfish

import (
	"context"

	"encoding/json"
	"github.com/dalali/certpush"
	"net/http"
	"strings"
	"testing"
)

const deviceWords = "fixture-device-words-2f9c"

// refuse answers a certificate POST with 400 and a message that must stay
// out of the error; every other request goes to the usual fake BMC.
func refuse(t *testing.T, f *fakeBMC, post func(*http.Request) bool) http.Handler {
	t.Helper()
	next := f.handler(t)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && post(r) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": deviceWords,
				"@Message.ExtendedInfo": []any{map[string]string{"MessageId": deviceWords, "Message": deviceWords}}}})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// No device words and no request path (an action target the BMC chose) in
// an upload error; the operation and every attempt's status stay.
func checkUploadError(t *testing.T, err error, want ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("want an error")
	}
	s := err.Error()
	if strings.Contains(s, deviceWords) || strings.Contains(s, "/redfish/") || strings.Contains(s, "Actions") {
		t.Fatalf("upload error shows the device's text or path: %v", err)
	}
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Fatalf("upload error %q lacks %q", s, w)
		}
	}
	if !isStatus(err, http.StatusBadRequest) {
		t.Fatalf("errors.As lost the status: %v", err)
	}
}

func TestReplaceUploadErrorBothAttempts(t *testing.T) {
	f := &fakeBMC{}
	next := refuse(t, f, func(r *http.Request) bool { return r.URL.Path == replaceTarget })
	n := 0
	d := coverageDevice(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == replaceTarget {
			n++
			if n == 1 {
				var body struct {
					Cert string `json:"CertificateString"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(syntheticFormatRefusal(body.Cert))
				return
			}
		}
		next.ServeHTTP(w, r)
	}), Config{Insecure: true})
	err := d.ImportSigned(context.Background(), testCert)
	checkUploadError(t, err, "redfish: replace certificate: redfish: POST: HTTP 400 (leaf alone: redfish: POST: HTTP 400)")
	if n != 2 {
		t.Fatal("expected two specifically authorized attempts")
	}
}

func TestReplaceUploadErrorChainOnly(t *testing.T) {
	d := coverageDevice(t, refuse(t, &fakeBMC{}, func(r *http.Request) bool { return r.URL.Path == replaceTarget }), Config{Insecure: true})
	err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM)})
	checkUploadError(t, err, "redfish: replace certificate: redfish: POST: HTTP 400")
}

func TestILOImportUploadError(t *testing.T) {
	d := coverageDevice(t, refuse(t, &fakeBMC{ilo: true}, func(r *http.Request) bool {
		return strings.Contains(r.URL.Path, "HpeHttpsCert.ImportCertificate")
	}), Config{Vendor: "ilo", Insecure: true})
	err := d.ImportSigned(context.Background(), testCert)
	checkUploadError(t, err, "redfish: iLO import certificate: redfish: POST: HTTP 400")
}
