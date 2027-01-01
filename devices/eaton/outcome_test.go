package eaton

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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

func fixtureReply(status int, body, media string, length int64) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{media}}, ContentLength: length, Body: io.NopCloser(strings.NewReader(body))}
}

func boundaryDevice(t *testing.T, change func(*http.Request) (*http.Response, error)) *Device {
	t.Helper()
	client := &http.Client{Transport: importBoundaryTransport(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			defer r.Body.Close()
		}
		switch r.Method + " " + r.URL.Path {
		case "POST " + tokenPath:
			return fixtureReply(200, `{"access_token":"fixture-token","token_type":"Bearer"}`, "application/json", -1), nil
		case "GET " + webserverPath:
			return fixtureReply(200, "{}", "application/json", -1), nil
		case "DELETE " + tokenPath:
			return fixtureReply(204, "", "", -1), nil
		default:
			return change(r)
		}
	})}
	d, e := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture-user", Password: "fixture-password", HTTPClient: client, CABFCompliance: true})
	if e != nil {
		t.Fatal(e)
	}
	return d
}

func TestImportOutcomeReceiptMatrix(t *testing.T) {
	leaf, chain, _ := testcert.Issued(false, "ups.example.test")
	for _, tc := range []struct {
		name             string
		status           int
		body, media      string
		length           int64
		unknown, success bool
	}{
		{"empty 200", 200, "", "", -1, false, true},
		{"empty object", 200, "{}", "application/json", -1, false, true},
		{"explicit success", 200, `{"success":true,"errorCode":0}`, "application/json", -1, false, true},
		{"no content", 204, "", "", -1, false, true},
		{"unexpected content", 204, "{}", "application/json", -1, true, false},
		{"accepted not finished", 202, "{}", "application/json", -1, true, false},
		{"redirect", 307, "", "", -1, true, false},
		{"timeout", 408, "", "", -1, true, false},
		{"quota", 429, "", "", -1, true, false},
		{"gateway", 502, "", "", -1, true, false},
		{"definite refusal", 400, `{"classCode":3,"errorCode":400}`, "application/json", -1, false, false},
		{"malformed refusal", 400, `{"classCode":3,`, "application/json", -1, true, false},
		{"nonfinal embedded status", 400, `{"status":202}`, "application/json", -1, true, false},
		{"impossible embedded status", 400, `{"http_status":-1}`, "application/json", -1, true, false},
		{"invalid HTTP status text", 403, `{"http_status":"ok"}`, "application/json", -1, true, false},
		{"malformed code type", 400, `{"errorCode":"bad"}`, "application/json", -1, true, false},
		{"malformed boolean type", 400, `{"success":{}}`, "application/json", -1, true, false},
		{"nested refusal", 400, `{"data":{"errorCode":400}}`, "application/json", -1, true, false},
		{"duplicate refusal", 400, `{"errorCode":400,"ERRORCODE":401}`, "application/json", -1, true, false},
		{"contradictory refusal", 403, `{"errorCode":400,"success":true}`, "application/json", -1, true, false},
		{"declared empty refusal", 403, "", "application/json", -1, true, false},
		{"truncated declared body", 200, "{}", "application/json", 12, true, false},
		{"oversize receipt", 200, strings.Repeat(" ", replyLimit+1), "", -1, true, false},
		{"embedded error", 200, `{"errorCode":400}`, "application/json", -1, true, false},
		{"unknown envelope", 200, `{"data":{"error":"fixture-secret"}}`, "application/json", -1, true, false},
		{"duplicate status", 200, `{"status":200,"STATUS":400}`, "application/json", -1, true, false},
		{"malformed", 200, `{} {}`, "application/json", -1, true, false},
		{"unexpected scalar", 200, `"ok"`, "application/json", -1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posts := 0
			d := boundaryDevice(t, func(r *http.Request) (*http.Response, error) {
				posts++
				if r.URL.Path != importPath || r.GetBody != nil {
					t.Error("mutation path or replay boundary")
				}
				var b map[string]string
				if json.NewDecoder(r.Body).Decode(&b) != nil || !strings.Contains(b["certificate"], strings.TrimSpace(string(chain))) {
					t.Error("expected one full chain")
				}
				resp := fixtureReply(tc.status, tc.body, tc.media, tc.length)
				if tc.status == 307 {
					resp.Header.Set("Location", "https://fixture.example.test"+importPath)
				}
				return resp, nil
			})
			e := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain})
			if (e == nil) != tc.success || errors.Is(e, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("wrong classification: %v", e)
			}
			if e != nil && strings.Contains(e.Error(), "fixture-secret") {
				t.Fatal("raw device reply leaked")
			}
			if posts != 1 {
				t.Fatalf("mutation count %d", posts)
			}
			if tc.unknown {
				e = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain})
				if e == nil || posts != 1 {
					t.Fatal("unknown upload must invalidate pending import")
				}
			}
		})
	}
}

func TestCSRReceiptAndPendingBoundary(t *testing.T) {
	csr := mustCSR(t)
	b, _ := pem.Decode(csr)
	b.Bytes[len(b.Bytes)-1] ^= 1
	corrupt := pem.EncodeToMemory(b)
	encoded, _ := json.Marshal(string(csr))
	for _, tc := range []struct {
		name, body string
		status     int
		valid      bool
	}{
		{"raw", string(csr), 200, true},
		{"string", string(encoded), 200, true},
		{"object", `{"csr":` + string(encoded) + `}`, 200, true},
		{"raw signature corrupt", string(corrupt), 200, false},
		{"leading log", "prefix " + string(csr), 200, false},
		{"two PEM", string(csr) + string(csr), 200, false},
		{"two fields", `{"csr":` + string(encoded) + `,"retVal":` + string(encoded) + `}`, 200, false},
		{"duplicate", `{"csr":` + string(encoded) + `,"CSR":` + string(encoded) + `}`, 200, false},
		{"embedded error", `{"csr":` + string(encoded) + `,"errorCode":400}`, 200, false},
		{"contradictory status", string(csr), 400, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			d := boundaryDevice(t, func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != csrGeneratePath {
					t.Error("unexpected mutation")
				}
				return fixtureReply(tc.status, tc.body, "", -1), nil
			})
			_, e := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: host})
			if (e == nil) != tc.valid || errors.Is(e, certpush.ErrOutcomeUnknown) == tc.valid {
				t.Fatalf("wrong CSR classification: %v", e)
			}
			leaf, chain, _ := testcert.Issued(false, host)
			if e = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain}); e == nil || calls != 1 {
				t.Fatal("stale signed leaf must not be uploaded")
			}
		})
	}
}

func TestCSRIdentityValidation(t *testing.T) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name           string
		dns            []string
		ips            []net.IP
		email          []string
		compliance, ok bool
	}{
		{"exact", []string{host}, nil, nil, true, true},
		{"extra DNS", []string{host, "other.example.test"}, nil, nil, true, false},
		{"missing requested name", []string{"other.example.test"}, nil, nil, true, false},
		{"IP excluded", []string{host}, []net.IP{net.ParseIP("192.0.2.1")}, nil, true, false},
		{"explicit noncompliance", []string{host}, []net.IP{net.ParseIP("192.0.2.1")}, nil, false, true},
		{"unsupported email", []string{host}, nil, []string{"fixture@localhost"}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: host}, DNSNames: tc.dns, IPAddresses: tc.ips, EmailAddresses: tc.email}, key)
			if e != nil {
				t.Fatal(e)
			}
			_, e = validateCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), certpush.CSRRequest{CommonName: host, AlternativeNames: []string{host}}, tc.compliance)
			if (e == nil) != tc.ok {
				t.Fatalf("invalid identity decision: %v", e)
			}
		})
	}
}

// The same cancellation and completed-response race applies to the import
// receipt parser. Invalid content must preserve uncertainty and the caller's
// cancellation without replaying the mutation or retaining an old CSR.
func TestImportSignedCanceledWithHTTPReceipt(t *testing.T) {
	const bearer = "fixture-import-cancel-token"
	const login, discovery, install, logout = "POST " + tokenPath, "GET " + webserverPath, "POST " + importPath, "DELETE " + tokenPath
	csr := mustCSR(t)
	ca := newTestCA(t)
	leaf, _ := ca.sign(t, csr)
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: ca.pem}
	for _, tc := range []struct {
		name, receipt string
		valid         bool
	}{
		{name: "malformed receipt", receipt: `{"success":`},
		{name: "contradictory receipt", receipt: `{"success":true,"error":"fixture-private-response"}`},
		{name: "valid empty receipt", receipt: "", valid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			client := &http.Client{Transport: importBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				step := r.Method + " " + r.URL.Path
				calls = append(calls, step)
				if step != login && r.Header.Get("Authorization") != "Bearer "+bearer {
					t.Error("operation did not use the established session")
				}
				switch step {
				case login:
					return fixtureReply(200, `{"access_token":"`+bearer+`"}`, "application/json", -1), nil
				case discovery:
					return fixtureReply(200, "{}", "application/json", -1), nil
				case install:
					var body map[string]string
					if r.GetBody != nil || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 || body["certificate"] != string(cert.FullChain()) || body["format"] != "PEM" {
						t.Error("wrong or replayable import request")
					}
					cancel()
					return fixtureReply(200, tc.receipt, "application/json", int64(len(tc.receipt))), nil
				case logout:
					if r.Context().Err() != nil {
						t.Error("logout inherited the canceled import context")
					}
					return fixtureReply(204, "", "", -1), nil
				default:
					t.Error("unexpected fixture operation")
					return fixtureReply(500, "", "", -1), nil
				}
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture-user", Password: "fixture-password", HTTPClient: client, CABFCompliance: true})
			if err != nil {
				t.Fatal(err)
			}
			d.pending, err = validateCSR(csr, certpush.CSRRequest{CommonName: host}, true)
			if err != nil {
				t.Fatal(err)
			}
			d.pendingNames = []string{host}
			err = d.ImportSigned(ctx, cert)
			if tc.valid {
				if err != nil {
					t.Fatalf("complete valid receipt changed semantics: %v", err)
				}
			} else {
				if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) || err == nil || !strings.Contains(err.Error(), "import response did not confirm") {
					t.Errorf("invalid receipt lost import/cancellation disposition: %v", err)
				}
				if err != nil && strings.Contains(err.Error(), "fixture-private-response") {
					t.Fatal("raw receipt leaked")
				}
			}
			if d.pending != nil || len(d.pendingNames) != 0 || !d.needsValidCSR {
				t.Fatal("import left the pending CSR usable")
			}
			if err := d.ImportSigned(t.Context(), cert); err == nil {
				t.Fatal("second import was permitted without generation")
			}
			if !slices.Equal(calls, []string{login, discovery, install, logout}) {
				t.Errorf("unexpected request sequence: %v", calls)
			}
		})
	}
}

func TestMutationPreDispatchAndPrivateCause(t *testing.T) {
	leaf, chain, _ := testcert.Issued(false, "ups.example.test")
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: chain}
	d := boundaryDevice(t, func(r *http.Request) (*http.Response, error) {
		return nil, errors.Join(io.EOF, errors.New("fixture-secret"))
	})
	e := d.ImportSigned(t.Context(), cert)
	if !errors.Is(e, certpush.ErrOutcomeUnknown) || !errors.Is(e, io.EOF) || strings.Contains(e.Error(), "fixture-secret") {
		t.Fatalf("wrong custom transport classification: %v", e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	e = d.ImportSigned(ctx, cert)
	if !errors.Is(e, context.Canceled) || errors.Is(e, certpush.ErrOutcomeUnknown) {
		t.Fatalf("wrong pre-dispatch cancellation: %v", e)
	}
	// Positive standard transport evidence: no connection can be obtained.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	base := srv.URL
	srv.Close()
	standard, e := New(Config{BaseURL: base, Username: "fixture", Password: "fixture", Insecure: true})
	if e != nil {
		t.Fatal(e)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+importPath, strings.NewReader("{}"))
	_, e = standard.do(t.Context(), req, "import certificate", importSigned)
	if e == nil || errors.Is(e, certpush.ErrOutcomeUnknown) {
		t.Fatalf("proven preconnection failure must not be unknown: %v", e)
	}
}

func TestDiscoveryAndLoginDoNotAuthorizeMutation(t *testing.T) {
	for _, tc := range []struct{ name, login, discovery string }{
		{"duplicate token", `{"access_token":"fixture","ACCESS_TOKEN":"other"}`, "{}"},
		{"nested login refusal", `{"access_token":"fixture","data":{"errorCode":400}}`, "{}"},
		{"login contradictory", `{"access_token":"fixture","errorCode":400}`, "{}"},
		{"duplicate action", `{"access_token":"fixture"}`, `{"serverAuthentication":{"csr":{"actions":{"#generate":"` + csrGeneratePath + `","#GENERATE":"` + csrGeneratePath + `"}}}}`},
		{"wrong local action", `{"access_token":"fixture"}`, `{"serverAuthentication":{"csr":{"actions":{"#generate":"/rest/other/actions/generate"}}}}`},
		{"nested failure status", `{"access_token":"fixture"}`, `{"serverAuthentication":{"csr":{"http_status":500}}}`},
		{"nested error status", `{"access_token":"fixture"}`, `{"serverAuthentication":{"csr":{"status":"error"}}}`},
		{"nested discovery refusal", `{"access_token":"fixture"}`, `{"serverAuthentication":{"csr":{"errorCode":400}}}`},
		{"malformed local action", `{"access_token":"fixture"}`, `{"serverAuthentication":{"csr":{"actions":{"#generate":"/rest/action?unexpected=true"}}}}`},
		{"explicit null action", `{"access_token":"fixture"}`, `{"serverAuthentication":{"csr":{"actions":{"#generate":null}}}}`},
		{"discovery refusal", `{"access_token":"fixture"}`, `{"errorCode":400}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := importBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				switch r.Method + " " + r.URL.Path {
				case "POST " + tokenPath:
					return fixtureReply(200, tc.login, "application/json", -1), nil
				case "GET " + webserverPath:
					return fixtureReply(200, tc.discovery, "application/json", -1), nil
				case "DELETE " + tokenPath:
					return fixtureReply(204, "", "", -1), nil
				default:
					t.Error("unexpected mutation")
					return fixtureReply(400, "", "", -1), nil
				}
			})
			d, e := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture", Password: "fixture", HTTPClient: &http.Client{Transport: transport}, CABFCompliance: true})
			if e != nil {
				t.Fatal(e)
			}
			_, e = d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: host})
			var status *httpx.StatusError
			if e == nil || errors.Is(e, certpush.ErrOutcomeUnknown) || errors.As(e, &status) {
				t.Fatalf("invalid read/login receipt: %v", e)
			}
		})
	}
}

func TestSuccessfulImportConsumesPendingCSR(t *testing.T) {
	csr := mustCSR(t)
	ca := newTestCA(t)
	leaf, _ := ca.sign(t, csr)
	posts := 0
	d := boundaryDevice(t, func(r *http.Request) (*http.Response, error) {
		posts++
		if r.URL.Path == csrGeneratePath {
			return fixtureReply(200, string(csr), "", -1), nil
		}
		if r.URL.Path == importPath {
			return fixtureReply(200, "{}", "application/json", -1), nil
		}
		t.Fatal("unexpected operation")
		return nil, nil
	})
	if _, e := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: host}); e != nil {
		t.Fatal(e)
	}
	if e := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: ca.pem}); e != nil {
		t.Fatal(e)
	}
	other, chain, _ := testcert.Issued(false, host)
	if e := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: other, ChainPEM: chain}); e == nil || posts != 2 {
		t.Fatal("consumed CSR must not authorize another import")
	}
}

func TestDefaultCSRRejectsMalformedIPIdentity(t *testing.T) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	for _, tmpl := range []*x509.CertificateRequest{
		{Subject: pkix.Name{CommonName: host}, DNSNames: []string{"192.0.2.1"}},
		{Subject: pkix.Name{CommonName: "192.0.2.1"}, DNSNames: []string{host}},
	} {
		der, e := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = validateCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), certpush.CSRRequest{}, true); e == nil {
			t.Fatal("compliance request accepted IP identity")
		}
	}
}

func TestChainRequiresMatchingIssuerAndNoDuplicates(t *testing.T) {
	ca := newTestCA(t)
	leaf, _ := ca.sign(t, mustCSR(t))
	if _, e := certificateChain(append(append(append([]byte{}, leaf...), ca.pem...), ca.pem...)); e == nil {
		t.Fatal("duplicate chain was accepted")
	}
	now := time.Now()
	other := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Different issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, other, other, &ca.key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = certificateChain(append(append([]byte{}, leaf...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)); e == nil {
		t.Fatal("wrong subject with matching signing key accepted")
	}
}
