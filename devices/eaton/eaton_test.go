package eaton

// The fake card replays the request and response shapes of Eaton's
// Network-M2 REST API documentation (https://documenter.getpostman.com/view/7058770/2sAYBSjt7J):
//   - POST /rest/mbdetnrs/1.0/oauth2/token with username, password,
//     "grant_type":"password", "scope":"GUIAccess"; 200 {"expires_in":899,
//     "token_type":"Bearer","access_token":...}, or 401 {"classCode":1,
//     "errorCode":200} for wrong credentials.
//   - GET .../certificatesManager/services/webserver ("Webserver certificate
//     data"), POST .../serverAuthentication/csr/actions/generate and
//     .../certificate/actions/import, DELETE .../oauth2/token.
//
// The import body {"certificate": PEM, "format": "PEM"} is the documented
// shape of the card's certificate imports (LDAP and SMTP CA import in the
// same documentation) and what the EatonM2Management PowerShell module and
// FoxDenHome devicecert.py send for the web server. The webserver resource's
// action links and the CSR answer as a JSON string follow devicecert.py.
// The user guide (3.7.7) says the import is "only available when CSR is
// generated", so the fake refuses an import before a CSR and one that
// doesn't match the key of the latest CSR.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

const host = "ups01.example.com"

type fakeCard struct {
	mu sync.Mutex
	t  *testing.T

	password     string
	serveLinks   bool // answer GET webserver with action links
	csrAsJSON    bool // CSR answer as a JSON string (else raw PEM)
	rejectChains bool // refuse imports with more than one certificate
	csrName      string

	tokens    map[string]bool
	key       *ecdsa.PrivateKey // key of the latest CSR
	csrBodies []string
	imports   []string
	served    []byte // leaf the web server serves
	logouts   int
	nextToken int
}

func newFakeCard(t *testing.T) *fakeCard {
	return &fakeCard{t: t, password: "Secret1!", serveLinks: true, csrAsJSON: true, csrName: host, tokens: map[string]bool{}, served: []byte("factory")}
}

func (f *fakeCard) authorized(r *http.Request) bool {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return f.tokens[tok]
}

func (f *fakeCard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	if r.URL.Path == tokenPath && r.Method == http.MethodPost {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b["grant_type"] != "password" || b["scope"] != "GUIAccess" || b["username"] != "admin" || b["password"] != f.password {
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			w.Header().Set("WWW-Authenticate", `Bearer realm="genepy"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("{\"classCode\":1,\n \"errorCode\":200\n}\n"))
			return
		}
		f.nextToken++
		tok := "ZmVkMmQ1MzVkNDgwNjc3MzU4" + string(rune('a'+f.nextToken))
		f.tokens[tok] = true
		_, _ = w.Write([]byte(`{"expires_in":899,"token_type":"Bearer","access_token":"` + tok + `","user_profile":"administrators"}`))
		return
	}
	if !f.authorized(r) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("{\"classCode\":1,\n \"errorCode\":204\n}\n"))
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "DELETE " + tokenPath:
		delete(f.tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		f.logouts++
		_, _ = w.Write([]byte("\n\n"))
	case "GET " + webserverPath:
		if !f.serveLinks {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"serverAuthentication":{"csr":{"actions":{"#generate":"` + csrGeneratePath + `"}},` +
			`"certificate":{"actions":{"#import":"` + importPath + `","#export":"` + webserverPath + `/serverAuthentication/certificate/actions/export"}}}}`))
	case "POST " + csrGeneratePath:
		var raw json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&raw)
		f.csrBodies = append(f.csrBodies, string(raw))
		var b struct {
			CACB bool `json:"cacbCompliance"`
		}
		_ = json.Unmarshal(raw, &b)
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		f.key = key
		tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: f.csrName}, DNSNames: []string{f.csrName}}
		if !b.CACB {
			tmpl.IPAddresses = []net.IP{net.ParseIP("192.0.2.10")}
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
		if err != nil {
			f.t.Fatal(err)
		}
		csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
		if f.csrAsJSON {
			out, _ := json.Marshal(string(csr))
			_, _ = w.Write(out)
		} else {
			_, _ = w.Write(csr)
		}
	case "POST " + importPath:
		var b map[string]string
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b["format"] != "PEM" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.imports = append(f.imports, b["certificate"])
		if f.key == nil {
			// The card imports only after it has made a CSR.
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"classCode":3,"errorCode":400}`))
			return
		}
		if f.rejectChains && strings.Count(b["certificate"], "BEGIN CERTIFICATE") > 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"classCode":3,"errorCode":400}`))
			return
		}
		blk, _ := pem.Decode([]byte(b["certificate"]))
		if blk == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || !c.PublicKey.(*ecdsa.PublicKey).Equal(&f.key.PublicKey) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"classCode":3,"errorCode":401}`))
			return
		}
		f.served = blk.Bytes
		f.key = nil // the CSR is used up
		_, _ = w.Write([]byte(`{}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// testCA signs CSRs like a public CA would, returning leaf + intermediate.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *testCA) sign(t *testing.T, csrPEM []byte) (leafPEM []byte, leafDER []byte) {
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), der
}

func setup(t *testing.T, f *fakeCard, cfg Config) *Device {
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	cfg.BaseURL = srv.URL
	if cfg.Username == "" {
		cfg.Username = "admin"
	}
	if cfg.Password == "" {
		cfg.Password = "Secret1!"
	}
	cfg.Insecure = true
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func renew(t *testing.T, d *Device, ca *testCA) []byte {
	ctx := context.Background()
	csr, err := d.GenerateCSR(ctx, certpush.CSRRequest{CommonName: host, AlternativeNames: []string{host}})
	if err != nil {
		t.Fatal(err)
	}
	leaf, der := ca.sign(t, csr)
	if err := d.ImportSigned(ctx, certpush.Certificate{CertPEM: append(leaf, ca.pem...)}); err != nil {
		t.Fatal(err)
	}
	return der
}

func TestFirstInstallAndRenewal(t *testing.T) {
	f := newFakeCard(t)
	d := setup(t, f, Config{CABFCompliance: true})
	ca := newTestCA(t)

	first := renew(t, d, ca)
	if string(f.served) != string(first) {
		t.Fatal("card does not serve the first certificate")
	}
	if len(f.imports) != 1 || strings.Count(f.imports[0], "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("expected one full-chain import, got %d: %q", len(f.imports), f.imports)
	}
	if f.csrBodies[0] != `{"cacbCompliance":true}` {
		t.Fatalf("CSR body %q", f.csrBodies[0])
	}

	// Renewal: a new CSR doesn't change what the card serves until the import.
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: host})
	if err != nil {
		t.Fatal(err)
	}
	if string(f.served) != string(first) {
		t.Fatal("generating a CSR changed the served certificate")
	}
	leaf, second := ca.sign(t, csr)
	if err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: ca.pem}); err != nil {
		t.Fatal(err)
	}
	if string(f.served) != string(second) || string(second) == string(first) {
		t.Fatal("card does not serve the renewed certificate")
	}
	// Every call logs out (2 per renewal).
	if f.logouts != 4 || len(f.tokens) != 0 {
		t.Fatalf("logouts %d, open sessions %d", f.logouts, len(f.tokens))
	}
}

func TestChainRefusalDoesNotFallbackToLeaf(t *testing.T) {
	f := newFakeCard(t)
	f.rejectChains = true
	f.csrAsJSON = false
	d := setup(t, f, Config{CABFCompliance: true})
	csr, e := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: host})
	if e != nil {
		t.Fatal(e)
	}
	ca := newTestCA(t)
	leaf, _ := ca.sign(t, csr)
	e = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: ca.pem})
	if e == nil || errors.Is(e, certpush.ErrOutcomeUnknown) || len(f.imports) != 1 || strings.Count(f.imports[0], "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("generic chain refusal was retried: %v", e)
	}
}
func TestExplicitLeafOnlyImport(t *testing.T) {
	f := newFakeCard(t)
	f.rejectChains = true
	f.csrAsJSON = false
	d := setup(t, f, Config{CABFCompliance: true, LeafOnly: true})
	got := renew(t, d, newTestCA(t))
	if string(f.served) != string(got) || len(f.imports) != 1 || strings.Count(f.imports[0], "BEGIN CERTIFICATE") != 1 {
		t.Fatal("explicit leaf-only mode did not issue one leaf import")
	}
}

func TestDocumentedPathsWithoutLinks(t *testing.T) {
	f := newFakeCard(t)
	f.serveLinks = false
	d := setup(t, f, Config{})
	got := renew(t, d, newTestCA(t))
	if string(f.served) != string(got) {
		t.Fatal("not installed")
	}
	// CABF compliance off: the documented empty request.
	if f.csrBodies[0] != "" {
		t.Fatalf("expected no CSR body, got %q", f.csrBodies[0])
	}
}

func TestWrongPassword(t *testing.T) {
	f := newFakeCard(t)
	d := setup(t, f, Config{Password: "wrong"})
	_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: host})
	if err == nil || !strings.Contains(err.Error(), "login refused") || !strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "errorCode") {
		t.Fatalf("got %v", err)
	}
}

func TestImportWithoutCSRFails(t *testing.T) {
	f := newFakeCard(t)
	d := setup(t, f, Config{})
	leaf, _ := newTestCA(t).sign(t, mustCSR(t))
	err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: leaf})
	if err == nil || !strings.Contains(err.Error(), "latest CSR") {
		t.Fatalf("got %v", err)
	}
	if string(f.served) != "factory" {
		t.Fatal("served certificate changed after a failed import")
	}
}

func TestCSRNameMismatch(t *testing.T) {
	f := newFakeCard(t)
	f.csrName = "ups01.localdomain"
	d := setup(t, f, Config{CABFCompliance: true})
	_, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: host})
	if err == nil || !strings.Contains(err.Error(), "host name and domain") {
		t.Fatalf("got %v", err)
	}
}

func TestForeignLinkIgnored(t *testing.T) {
	d, _ := New(Config{BaseURL: "https://ups01.example.com", Username: "a", Password: "b"})
	if p := d.localPath("https://evil.example.net/rest/mbdetnrs/1.0/x"); p != "" {
		t.Fatalf("foreign link accepted: %q", p)
	}
	if p := d.localPath("https://ups01.example.com/rest/mbdetnrs/1.0/x"); p != "/rest/mbdetnrs/1.0/x" {
		t.Fatalf("got %q", p)
	}
	if p := d.localPath("/rest/mbdetnrs/1.0/x"); p != "/rest/mbdetnrs/1.0/x" {
		t.Fatalf("got %q", p)
	}
}

func TestExtractCSR(t *testing.T) {
	csr := mustCSR(t)
	obj, _ := json.Marshal(map[string]string{"csr": string(csr)})
	str, _ := json.Marshal(string(csr))
	for _, in := range [][]byte{csr, obj, str} {
		if out, err := extractCSR(in); err != nil || !strings.Contains(string(out), "BEGIN CERTIFICATE REQUEST") {
			t.Fatalf("%s: %v", in, err)
		}
	}
	if _, err := extractCSR([]byte(`{"retVal":""}`)); err == nil {
		t.Fatal("expected error")
	}
}

func mustCSR(t *testing.T) []byte {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_EATON_URL", "https://ups01.example.com")
	t.Setenv("CERTPUSH_EATON_USERNAME", "admin")
	t.Setenv("CERTPUSH_EATON_PASSWORD", "x")
	t.Setenv("CERTPUSH_EATON_CABF_COMPLIANCE", "") // unset: defaults to true
	c, err := ConfigFromEnv()
	if err != nil || !c.CABFCompliance || c.Insecure {
		t.Fatalf("%+v %v", c, err)
	}
	t.Setenv("CERTPUSH_EATON_PASSWORD", "")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "CERTPUSH_EATON_PASSWORD") {
		t.Fatalf("got %v", err)
	}
}

// The token request carries the password in its body, which Go resends on a
// 307 redirect; a redirect to another host must not be followed.
func TestNoCredentialsToAnotherHost(t *testing.T) {
	var leaked bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	d, err := New(Config{BaseURL: redir.URL, Username: "admin", Password: "Secret1!", HTTPClient: redir.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: host}); err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("got %v", err)
	}
	if leaked {
		t.Fatal("the login was sent to another host")
	}
}

func TestSameOriginLoginRedirectPreservesEatonRenewal(t *testing.T) {
	// Eaton Network-M2 REST API: OAuth token login, CSR generation and
	// certificate import. A redirect within the same HTTPS origin should
	// still allow the documented flow; the cross-origin guard is tested above.
	f := newFakeCard(t)
	const redirectedLogin = "/same-origin-token"
	redirects := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == tokenPath:
			http.Redirect(w, r, redirectedLogin, http.StatusTemporaryRedirect)
			return
		case r.URL.Path == redirectedLogin:
			redirects++
			r.URL.Path = tokenPath
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: f.password, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	installed := renew(t, d, newTestCA(t))
	if redirects != 2 || len(f.csrBodies) != 1 || len(f.imports) != 1 ||
		string(f.served) != string(installed) || f.logouts != 2 || len(f.tokens) != 0 {
		t.Fatal("same-origin redirects should allow authenticated CSR and import with both sessions closed")
	}
}

// No raw device reply, even short echoed values, is printed on an invalid CSR.
func TestNoCSRAnswerIsShortened(t *testing.T) {
	blob := strings.Repeat("QUJD", 40)
	_, err := extractCSR([]byte(`{"fake":"` + blob + `"}`))
	if err == nil || strings.Contains(err.Error(), blob[:64]) || !strings.Contains(err.Error(), "unambiguous PEM") {
		t.Fatalf("got %v", err)
	}
}
