package ilo4

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

// fakeILO serves the RIBCL endpoint shaped after a real iLO 4: the CSR script
// answers 0x0088 while the iLO is "generating" and returns the CSR once it is
// ready; the import script answers 0x0000 with a reset notice.
type fakeILO struct {
	mu sync.Mutex
	// cn is the common name put into the generated CSR.
	cn string
	// readyAfter is how many CSR requests answer 0x0088 before the CSR comes.
	readyAfter int
	// staleOnce makes the first CSR request return the CSR of an earlier
	// request (a different common name), like re-running against an iLO 4
	// that still holds the old one.
	staleOnce  bool
	failImport string
	// failImportStatus is the status used with failImport.
	failImportStatus string

	csrAttempts int
	lastScript  string
	importBody  string

	csrPEM   string
	stalePEM string
}

func (f *fakeILO) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ribcl", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		f.lastScript = string(body)
		u, p, ok := r.BasicAuth()
		if !ok || u != "admin" || p != "secret" {
			f.write(w, "0x0001", "fake: login refused")
			return
		}
		switch {
		case strings.Contains(string(body), "<CERTIFICATE_SIGNING_REQUEST"):
			f.csrAttempts++
			if f.staleOnce && f.csrAttempts == 1 {
				f.writeCSR(w, f.stalePEM)
				return
			}
			if f.csrAttempts <= f.readyAfter {
				f.write(w, "0x0088", "fake: still making the CSR")
				return
			}
			f.writeCSR(w, f.csrPEM)
		case strings.Contains(string(body), "<IMPORT_CERTIFICATE"):
			f.importBody = string(body)
			if f.failImport != "" {
				status := f.failImportStatus
				if status == "" {
					status = "0x0001"
				}
				f.write(w, status, f.failImport)
				return
			}
			f.write(w, "0x0000", "fake: done")
			_, _ = io.WriteString(w, "\n<INFORM>fake: resets after the script</INFORM>\n")
		default:
			f.write(w, "0x0001", "fake: unknown script")
		}
	})
	return mux
}

func (f *fakeILO) write(w io.Writer, status, msg string) {
	fmt.Fprintf(w, "<?xml version=\"1.0\"?>\n<RIBCL VERSION=\"2.23\">\n<RESPONSE\n    STATUS=%q\n    MESSAGE='%s'\n     />\n</RIBCL>\n", status, msg)
}

func (f *fakeILO) writeCSR(w io.Writer, csrPEM string) {
	fmt.Fprintf(w, "<?xml version=\"1.0\"?>\n<RIBCL VERSION=\"2.23\">\n<RESPONSE\n    STATUS=%q\n    MESSAGE='fake: done'\n     />\n<CERTIFICATE_SIGNING_REQUEST>\n%s\n</CERTIFICATE_SIGNING_REQUEST>\n</RIBCL>\n", "0x0000", csrPEM)
}

func makeCSR(t *testing.T, cn string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func newFake(t *testing.T, f *fakeILO, cn string) *Device {
	t.Helper()
	f.cn = cn
	f.csrPEM = makeCSR(t, cn)
	if f.staleOnce && f.stalePEM == "" {
		f.stalePEM = makeCSR(t, "stale.example.com")
	}
	srv := httptest.NewTLSServer(f.handler(t))
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "secret", Insecure: true,
		CSRWait: 10 * time.Second, PollEvery: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

const (
	leafPEM  = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n"
	chainPEM = "-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----\n"
)

func TestGenerateCSRRejectsWildcard(t *testing.T) {
	f := &fakeILO{}
	d := newFake(t, f, "*.zydmall.app")
	_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "*.zydmall.app"})
	if err == nil || !strings.Contains(err.Error(), "exact DNS name") {
		t.Fatalf("expected an exact-name error, got %v", err)
	}
	if f.csrAttempts != 0 {
		t.Fatal("no RIBCL request should have been sent for a wildcard")
	}
}

func TestGenerateCSRRejectsExtraNames(t *testing.T) {
	f := &fakeILO{}
	d := newFake(t, f, "ilo01.example.com")
	_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{
		CommonName:       "ilo01.example.com",
		AlternativeNames: []string{"ilo01.example.com", "ilo01"},
	})
	if err == nil || !strings.Contains(err.Error(), "subject alternative names") {
		t.Fatalf("expected a SAN error, got %v", err)
	}
	if f.csrAttempts != 0 {
		t.Fatal("no RIBCL request should have been sent")
	}
}

func TestGenerateCSRPollsUntilReady(t *testing.T) {
	f := &fakeILO{readyAfter: 2}
	d := newFake(t, f, "ilo01.example.com")
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ilo01.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(csr), "CERTIFICATE REQUEST") {
		t.Fatalf("unexpected CSR %q", csr)
	}
	if f.csrAttempts != 3 {
		t.Fatalf("expected 3 RIBCL requests (2 generating + 1 ready), got %d", f.csrAttempts)
	}
	for _, want := range []string{
		`CSR_COMMON_NAME VALUE="ilo01.example.com"`,
		`USER_LOGIN="admin"`,
		`PASSWORD="secret"`,
		`MODE="write"`,
		"<CERTIFICATE_SIGNING_REQUEST>",
	} {
		if !strings.Contains(f.lastScript, want) {
			t.Fatalf("script missing %q:\n%s", want, f.lastScript)
		}
	}
}

func TestGenerateCSRPollsWellFormedEarlierCSR(t *testing.T) {
	f := &fakeILO{readyAfter: 0, staleOnce: true}
	d := newFake(t, f, "ilo01.example.com")
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ilo01.example.com"})
	if err != nil || !matchingCSR(csr, certpush.CSRRequest{CommonName: "ilo01.example.com"}) || strings.TrimSpace(string(csr)) != strings.TrimSpace(f.csrPEM) || f.csrAttempts != 2 {
		t.Fatalf("expected the exact requested CSR after one stale reply: %v, %d attempts", err, f.csrAttempts)
	}
}

func TestGenerateCSRTimeout(t *testing.T) {
	f := &fakeILO{readyAfter: 1 << 30}
	d := newFake(t, f, "ilo01.example.com")
	d.cfg.CSRWait = 300 * time.Millisecond
	_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ilo01.example.com"})
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "no new CSR") {
		t.Fatalf("expected a timeout error, got %v", err)
	}
}

func TestGenerateCSRWrongCredentials(t *testing.T) {
	f := &fakeILO{}
	d := newFake(t, f, "ilo01.example.com")
	d.cfg.Password = "wrong"
	_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ilo01.example.com"})
	if err == nil || !strings.Contains(err.Error(), "iLO 4 refused the CSR request") || strings.Contains(err.Error(), "fake: login refused") {
		t.Fatalf("expected the credential error, got %v", err)
	}
}

func TestImportSignedSendsLeafAndReset(t *testing.T) {
	f := &fakeILO{}
	d := newFake(t, f, "ilo01.example.com")
	cert := certpush.Certificate{CertPEM: []byte(leafPEM + chainPEM)}
	if err := d.ImportSigned(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.importBody, "LEAF") {
		t.Fatalf("leaf missing from import:\n%s", f.importBody)
	}
	if strings.Contains(f.importBody, "CHAIN") {
		t.Fatalf("iLO 4 takes a single certificate, but the chain was sent too:\n%s", f.importBody)
	}
	if !strings.Contains(f.importBody, "<RESET_RIB/>") {
		t.Fatalf("RESET_RIB missing:\n%s", f.importBody)
	}
	if !strings.Contains(f.importBody, "<IMPORT_CERTIFICATE>") {
		t.Fatalf("IMPORT_CERTIFICATE missing:\n%s", f.importBody)
	}
}

func TestImportSignedSurfacesError(t *testing.T) {
	f := &fakeILO{failImport: "fake: certificate refused"}
	d := newFake(t, f, "ilo01.example.com")
	err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM)})
	if err == nil || !strings.Contains(err.Error(), "iLO 4 refused the certificate") || strings.Contains(err.Error(), "fake: certificate refused") {
		t.Fatalf("expected the iLO 4 error, got %v", err)
	}
}

func TestAddress(t *testing.T) {
	f := &fakeILO{}
	d := newFake(t, f, "ilo01.example.com")
	_ = f
	d.base, _ = url.Parse("https://ilo01.example.com")
	if d.Address() != "ilo01.example.com:443" {
		t.Fatalf("address %q", d.Address())
	}
	d.base, _ = url.Parse("https://ilo01.example.com:8443")
	if d.Address() != "ilo01.example.com:8443" {
		t.Fatalf("address %q", d.Address())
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

// An import refused at the HTTP level keeps the device's words out of the
// error too.
func TestImportHTTPErrorKeepsDeviceWordsOut(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "fake: device words 7c1e")
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "secret", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	err = d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM)})
	if err == nil || !strings.Contains(err.Error(), "ilo4: import") || !strings.Contains(err.Error(), "HTTP 500") || strings.Contains(err.Error(), "7c1e") {
		t.Fatalf("got %v", err)
	}
}

// The iLO 4's certificate is checked unless Insecure is set.
func TestTLSCheckedUnlessInsecure(t *testing.T) {
	f := &fakeILO{}
	srv := httptest.NewTLSServer(f.handler(t))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	err = d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM)})
	if err == nil || f.importBody != "" {
		t.Fatalf("an unchecked certificate was accepted: %v", err)
	}
}
