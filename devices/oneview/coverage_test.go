package oneview

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

func TestUnsafeCertificateInputNeverReachesOneView(t *testing.T) {
	_, good := csrAndCert(t, true)
	_, wrongHost := csrAndCert(t, false)
	badDER := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	skipped := []byte("-----BEGIN CERTIFICATE-----\n?\n-----END CERTIFICATE-----\n")
	skipped = append(skipped, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic")})...)
	skipped = append(skipped, good...)
	for _, tt := range []struct {
		name, message string
		input         certpush.Certificate
	}{
		{"private key", "only a certificate signed", certpush.Certificate{CertPEM: good, KeyPEM: []byte("synthetic non-PEM key")}},
		{"empty leaf", "empty certificate chain", certpush.Certificate{}},
		{"unexpected PEM type", "expected a PEM certificate chain", certpush.Certificate{CertPEM: []byte("not a certificate")}},
		{"broken PEM body", "invalid certificate PEM", certpush.Certificate{CertPEM: []byte("-----BEGIN CERTIFICATE-----\n?\n-----END CERTIFICATE-----\n")}},
		{"skipped private key block", "invalid certificate PEM", certpush.Certificate{CertPEM: skipped}},
		{"broken DER body", "invalid certificate in chain", certpush.Certificate{CertPEM: badDER}},
		{"unrelated intermediate", "ordered leaf first", certpush.Certificate{CertPEM: good, ChainPEM: wrongHost}},
		{"wrong listener name", "does not cover", certpush.Certificate{CertPEM: wrongHost}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			d := serverDevice(t, func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			})
			// Use a DNS target for the hostname check; no request can reach it.
			d.hostname = "site.example.test"
			err := d.ImportSigned(context.Background(), tt.input)
			if err == nil || !strings.Contains(err.Error(), tt.message) || requests.Load() != 0 {
				t.Fatalf("want an early %q error, got %v with %d requests", tt.message, err, requests.Load())
			}
		})
	}
}

func TestCSRResponseFailureStillLogsOut(t *testing.T) {
	signed, _ := csrAndCert(t, true)
	unsigned, _ := pem.Decode([]byte(signed))
	unsigned.Bytes[len(unsigned.Bytes)-1] ^= 1
	unsupportedKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	shortKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	csr := func(key any) string {
		t.Helper()
		data, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			DNSNames: []string{"site.example.test"},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: data}))
	}
	for _, tt := range []struct{ name, pem, message string }{
		{"missing PEM", "", "invalid CSR PEM"},
		{"unsigned", string(pem.EncodeToMemory(unsigned)), "invalid or unsigned CSR"},
		{"weak RSA", csr(shortKey), "undersized RSA"},
		{"unsupported signing key", csr(unsupportedKey), "unsupported CSR key type"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logouts, generates atomic.Int32
			// Uses the public OneView appliance-certificate and login API
			// formats cited on fixture; all PKI data was generated above.
			d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != csrPath {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				generates.Add(1)
				_ = json.NewEncoder(w).Encode(pemData{tt.pem})
			}, &logouts))
			out, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
			if len(out) != 0 || err == nil || !strings.Contains(err.Error(), tt.message) || generates.Load() != 1 || logouts.Load() != 1 {
				t.Fatalf("want %q after a single generation and logout, got %v", tt.message, err)
			}
		})
	}
}

func TestImportPendingTaskTimeoutAndCleanup(t *testing.T) {
	_, cert := csrAndCert(t, true)
	var logouts, imports, polls atomic.Int32
	// HPE OneView appliance-certificate upload uses an accepted task with
	// polling; the synthetic task below never completes.
	// https://support.hpe.com/docs/display/public/dp00007131en_us/index.html#appliance-certificates
	d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == httpsCert:
			imports.Add(1)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: "Pending"})
		case r.Method == http.MethodGet && r.URL.Path == taskPath:
			polls.Add(1)
			_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: "Running"})
		default:
			t.Errorf("unexpected task request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}, &logouts))
	d.taskTimeout = 250 * time.Millisecond
	err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: cert})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "deadline") ||
		imports.Load() != 1 || polls.Load() == 0 || logouts.Load() != 1 {
		t.Fatalf("want one import, pending task and logout; got %d/%d/%d: %v", imports.Load(), polls.Load(), logouts.Load(), err)
	}
}

func TestMalformedLoginFailsBeforeCSR(t *testing.T) {
	for _, tt := range []struct{ name, body, want string }{
		{"empty session", `{"sessionID":""}`, "invalid session ID"},
		{"unsafe session", `{"sessionID":"fixture token"}`, "invalid session ID"},
		{"truncated response", `{"sessionID":`, "invalid API response"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			d := serverDevice(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != login {
					t.Error("request followed unusable login")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = io.WriteString(w, tt.body)
			})
			_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
			if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "fixture token") || requests.Load() != 1 {
				t.Fatalf("bad login was not isolated: %v", err)
			}
		})
	}
}
