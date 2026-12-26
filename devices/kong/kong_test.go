package kong

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const (
	fixtureID    = "dbc4a90a-2132-4d22-8a23-12bad52103ff"
	fixtureToken = "fixture-admin-token"
	firstName    = "first.example.test"
	secondName   = "second.example.test"
)

type fakeGateway struct {
	mu        sync.Mutex
	entity    certificate
	installed upload
	requests  []string
	foreign   bool
	reject    bool
}

func (f *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if r.Header.Get("Kong-Admin-Token") != fixtureToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	const base = "/workspace/certificates"
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/"):
		// GET by SNI returns the associated certificate and the entire
		// list of its SNIs, or 404 when the name isn't present.
		// https://github.com/Kong/kong/blob/master/kong/api/routes/certificates.lua
		name := strings.TrimPrefix(r.URL.Path, base+"/")
		if f.foreign && name == secondName {
			_ = json.NewEncoder(w).Encode(certificate{ID: fixtureID, SNIs: []string{secondName}})
		} else if slices.Contains(f.entity.SNIs, name) {
			_ = json.NewEncoder(w).Encode(f.entity)
		} else {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"fake: no such SNI"}`))
		}
	case r.Method == http.MethodPost && r.URL.Path == base:
		// https://developer.konghq.com/gateway/entities/certificate/
		u := upload{}
		if json.NewDecoder(r.Body).Decode(&u) != nil || r.Header.Get("Content-Type") != "application/json" ||
			u.Cert == "" || u.Key == "" || len(u.SNIs) == 0 || len(u.Tags) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.reject {
			// Return a body containing fixture secrets to assert that the
			// provider does not expose any part of an upstream rejection.
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(fixtureToken + "\n" + u.Key))
			return
		}
		f.entity = certificate{ID: fixtureID, SNIs: u.SNIs, Tags: u.Tags}
		f.installed = u
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(f.entity)
	case r.Method == http.MethodPatch && r.URL.Path == base+"/"+fixtureID:
		// PATCH with omitted SNIs leaves existing bindings untouched.
		// https://github.com/Kong/kong/blob/master/kong/db/dao/certificates.lua
		u := upload{}
		if json.NewDecoder(r.Body).Decode(&u) != nil || u.Cert == "" || u.Key == "" ||
			u.SNIs != nil || u.Tags != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.installed.Cert, f.installed.Key = u.Cert, u.Key
		_ = json.NewEncoder(w).Encode(f.entity)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func newFake(t *testing.T, f *fakeGateway) *Device {
	t.Helper()
	s := httptest.NewTLSServer(f)
	t.Cleanup(s.Close)
	d, err := New(Config{
		BaseURL: s.URL + "/workspace", VerifyAddr: "gateway.example.test:8443",
		AdminToken: fixtureToken, HTTPClient: s.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func certFor(names ...string) certpush.Certificate {
	cert, key := testcert.SelfSigned(names...)
	return certpush.Certificate{CertPEM: cert, KeyPEM: key}
}

func TestInstallAndRenew(t *testing.T) {
	f := &fakeGateway{}
	d := newFake(t, f)
	if d.Name() != "kong" || d.Address() != "gateway.example.test:8443" {
		t.Fatal("wrong device name or data-plane address")
	}
	ctx := context.Background()
	initial := certFor(firstName, secondName)
	// A second certificate stands in for a chain entry. The provider must
	// preserve the concatenated PEM, not extract just the first leaf.
	initial.ChainPEM = certFor("chain.example.test").CertPEM
	if err := d.Install(ctx, initial); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	installed, originalID := f.installed, f.entity.ID
	f.mu.Unlock()
	if installed.Cert != string(initial.FullChain()) || installed.Key != string(initial.KeyPEM) {
		t.Fatal("first install did not send the complete chain and key")
	}

	renewal := certFor(secondName, firstName)
	if err := d.Install(ctx, renewal); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.entity.ID != originalID || !slices.Equal(f.entity.SNIs, []string{firstName, secondName}) ||
		!slices.Equal(f.entity.Tags, installed.Tags) ||
		f.installed.Cert != string(renewal.FullChain()) || f.installed.Key != string(renewal.KeyPEM) {
		t.Fatal("renewal did not replace only the original certificate and key")
	}
	want := []string{
		"GET /workspace/certificates/" + firstName,
		"GET /workspace/certificates/" + secondName,
		"POST /workspace/certificates",
		"GET /workspace/certificates/" + firstName,
		"GET /workspace/certificates/" + secondName,
		"PATCH /workspace/certificates/" + fixtureID,
	}
	if !reflect.DeepEqual(f.requests, want) {
		t.Fatalf("unexpected requests: %v", f.requests)
	}
}

func TestForeignSNIStopsBeforeAnyWrite(t *testing.T) {
	f := &fakeGateway{foreign: true}
	d := newFake(t, f)
	err := d.Install(context.Background(), certFor(firstName, secondName))
	if err == nil || !strings.Contains(err.Error(), "certpush didn't create") {
		t.Fatalf("wanted a conflict, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.requests, []string{
		"GET /workspace/certificates/" + firstName,
		"GET /workspace/certificates/" + secondName,
	}) || f.installed.Cert != "" {
		t.Fatalf("conflict must be read-only, got %v", f.requests)
	}
}

func TestRefusesChangedSNIs(t *testing.T) {
	f := &fakeGateway{}
	d := newFake(t, f)
	ctx := context.Background()
	if err := d.Install(ctx, certFor(firstName, secondName)); err != nil {
		t.Fatal(err)
	}
	if err := d.Install(ctx, certFor(firstName)); err == nil || !strings.Contains(err.Error(), "bound differently from what certpush expects") {
		t.Fatalf("a different SNI set: want the certpush-certificate message, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) != 4 || !strings.HasPrefix(f.requests[3], "GET ") {
		t.Fatalf("conflict must be read-only, got %v", f.requests)
	}
}

func TestUpstreamErrorDoesNotExposeKeyOrAdminToken(t *testing.T) {
	f := &fakeGateway{reject: true}
	d := newFake(t, f)
	err := d.Install(context.Background(), certFor(firstName))
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") ||
		strings.Contains(err.Error(), fixtureToken) || strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Fatal("wanted a sanitized HTTP 400")
	}
}

func TestInsecureURLRejectedWithoutEchoingIt(t *testing.T) {
	_, err := New(Config{BaseURL: "http://demo:generated-fixture-password@localhost", VerifyAddr: "gateway.example.test:8443"})
	if err == nil || strings.Contains(err.Error(), "generated-fixture-password") {
		t.Fatal("wanted a sanitized error for insecure URL")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_KONG_URL", "https://admin.example.test:8444")
	t.Setenv("CERTPUSH_KONG_VERIFY_ADDR", "gateway.example.test:8443")
	t.Setenv("CERTPUSH_KONG_ADMIN_TOKEN", fixtureToken)
	t.Setenv("CERTPUSH_KONG_INSECURE", "true")
	cfg, err := ConfigFromEnv()
	if err != nil || cfg.BaseURL != "https://admin.example.test:8444" ||
		cfg.VerifyAddr != "gateway.example.test:8443" || cfg.AdminToken != fixtureToken || !cfg.Insecure {
		t.Fatal("Kong environment was not read correctly")
	}
}

// Kong documents that a configured ECDSA alternate can take precedence
// for clients that support it, even after the primary RSA pair is replaced:
// https://developer.konghq.com/operator/reference/custom-resources/
func TestOwnedAlternateStopsSingleCertificateRenewal(t *testing.T) {
	f := &fakeGateway{}
	d := newFake(t, f)
	ctx := context.Background()
	leaf, key := testcert.SelfSignedRSA(firstName)
	if err := d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	alternate := certFor(firstName)
	f.entity.AltCert, f.entity.AltKey, f.requests = string(alternate.CertPEM), string(alternate.KeyPEM), nil
	f.mu.Unlock()
	next, nextKey := testcert.SelfSignedRSA(firstName)
	err := d.Install(ctx, certpush.Certificate{CertPEM: next, KeyPEM: nextKey})
	if err == nil || !strings.Contains(err.Error(), "alternate certificate") {
		t.Fatalf("want a refusal before changing a dual certificate, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.installed.Cert != string(leaf) || !slices.Equal(f.requests, []string{"GET /workspace/certificates/" + firstName}) {
		t.Fatalf("dual certificate was modified, request methods %v", f.requests)
	}
}
