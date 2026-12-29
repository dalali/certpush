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
	leaf, issuer, _ := testcert.Issued(false, "fixture.example.test")
	// Issued's CA subject is fixed; this other fixture's different signer
	// exercises signature validation even when issuer and subject names agree.
	_, unrelated, _ := testcert.Issued(false, "other.example.test")
	privateLeaf, privateIntermediate, privateRoot, _ := privateInstallChain(t)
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
		{"unrelated issuer with matching DN", "certificate 1 is not issued by certificate 2", append(bytes.Clone(leaf), unrelated...)},
		{"reversed", "certificate 1 is not issued by certificate 2", append(bytes.Clone(issuer), leaf...)},
		{"out of order", "certificate 1 is not issued by certificate 2", bytes.Join([][]byte{privateLeaf, privateRoot, privateIntermediate}, nil)},
		{"unrelated final issuer", "certificate 2 is not issued by certificate 3", bytes.Join([][]byte{privateLeaf, privateIntermediate, unrelated}, nil)},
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
	leaf, intermediate, root, key := privateInstallChain(t)
	// An omitted root is valid; the last supplied certificate need not be
	// self-signed. Files that include the root are also accepted.
	for _, want := range [][]byte{leaf, bytes.Join([][]byte{leaf, intermediate}, nil), bytes.Join([][]byte{leaf, intermediate, root}, nil)} {
		got, err := signedCertificatePEM(append(bytes.Clone(key), want...))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("valid certificates were not preserved without their key")
		}
	}
}

func TestCLIImportAllowsLeafAndOrderedChainThroughPreflight(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	leaf, intermediate, _, _ := privateInstallChain(t)
	env := []string{"CERTPUSH_REDFISH_URL=" + srv.URL, "CERTPUSH_REDFISH_USERNAME=fixture",
		"CERTPUSH_REDFISH_PASSWORD=fixture-password", "CERTPUSH_REDFISH_INSECURE=true"}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"leaf only", leaf},
		{"ordered chain without a root", bytes.Join([][]byte{leaf, intermediate}, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			f := filepath.Join(dir, "signed.pem")
			if err := os.WriteFile(f, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			before := requests.Load()
			runCLIChild(t, dir, []string{"import", "--device", "redfish", "--cert", f, "--verify=false"}, env)
			// The fixture deliberately refuses these requests; only reaching
			// the provider is under test, not a successful install.
			if requests.Load() <= before {
				t.Fatal("valid signed certificate did not reach the fake provider")
			}
		})
	}
}
