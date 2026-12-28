package main

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestCLIImportRejectsInvalidCertificateBeforeRequests(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	dir := t.TempDir()
	leaf, _ := testcert.SelfSigned("fixture.example.test")
	const sentinel = "synthetic invalid certificate material"
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(sentinel)})
	env := []string{"CERTPUSH_REDFISH_URL=" + srv.URL, "CERTPUSH_REDFISH_USERNAME=fixture",
		"CERTPUSH_REDFISH_PASSWORD=fixture-password", "CERTPUSH_REDFISH_INSECURE=true"}
	for _, tc := range []struct {
		name, want string
		data       []byte
	}{
		{"leaf", "certificate 1 is not valid X.509", bad},
		{"intermediate", "certificate 2 is not valid X.509", append(bytes.Clone(leaf), bad...)},
		{"malformed intermediate", "contains a malformed PEM certificate block", append(bytes.Clone(leaf), []byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")...)},
		{"unterminated intermediate", "contains a malformed PEM certificate block", append(bytes.Clone(leaf), []byte("-----BEGIN CERTIFICATE-----\n")...)},
	} {
		for _, verify := range []string{"true", "false"} {
			t.Run(tc.name+"/"+verify, func(t *testing.T) {
				f := filepath.Join(t.TempDir(), "signed.pem")
				if err := os.WriteFile(f, tc.data, 0600); err != nil {
					t.Fatal(err)
				}
				code, output := runCLIChild(t, dir, []string{"import", "--device", "redfish", "--cert", f, "--verify=" + verify}, env)
				if code == 0 || !strings.Contains(output, tc.want) || strings.Contains(output, sentinel) {
					t.Fatal("invalid signed certificate lacked a safe preflight error")
				}
				if strings.Contains(output, "Warning:") {
					t.Fatal("invalid signed certificate emitted a management TLS warning before preflight")
				}
				if requests.Load() != 0 {
					t.Fatal("invalid signed certificate reached the device")
				}
			})
		}
	}
}

func TestSignedCertificatePEMKeepsOnlyValidCertificates(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	extra, _ := testcert.SelfSigned("fixture-chain.example.test")
	for _, want := range [][]byte{leaf, append(bytes.Clone(leaf), extra...)} {
		got, err := signedCertificatePEM(append(bytes.Clone(key), want...))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("valid certificates were not preserved without their key")
		}
	}
}
