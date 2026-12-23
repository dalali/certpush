package apisix

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestInstallCreatesThenReplacesSameResource(t *testing.T) {
	cert1, key1 := testcert.SelfSigned("site.example.test")
	cert2, key2 := testcert.SelfSigned("site.example.test")
	chain, _ := testcert.SelfSigned("issuer.example.test")
	inputs := []certpush.Certificate{
		{CertPEM: cert1, KeyPEM: key1, ChainPEM: chain},
		{CertPEM: cert2, KeyPEM: key2, ChainPEM: chain},
	}
	// APISIX Admin API SSL resource and standard update response:
	// https://apisix.apache.org/docs/apisix/admin-api/#ssl
	requests := make(chan sslResource, 2)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/apisix/admin/ssls/certpush-site" ||
			r.Header.Get("X-API-KEY") != "fake-admin-key" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong SSL resource method, path, or headers")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body sslResource
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		code := http.StatusCreated
		if len(requests) != 0 {
			code = http.StatusOK
		}
		select {
		case requests <- body:
		default:
			t.Error("unexpected extra SSL write")
		}
		w.WriteHeader(code)
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, APIKey: "fake-admin-key", SSLID: "certpush-site",
		VerifyAddr: "gateway.example.test:9443", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "apisix" || d.Address() != "gateway.example.test:9443" {
		t.Fatal("verification must point to the gateway TLS listener, not the Admin API")
	}
	for _, input := range inputs {
		if err := d.Install(context.Background(), input); err != nil {
			t.Fatal(err)
		}
	}
	for i, input := range inputs {
		select {
		case got := <-requests:
			if got.Cert != string(input.FullChain()) || got.Key != string(input.KeyPEM) ||
				!reflect.DeepEqual(got.SNIs, []string{"site.example.test"}) {
				t.Errorf("write %d did not contain the expected cert chain, key, and SNIs", i+1)
			}
		default:
			t.Fatal("missing SSL write")
		}
	}
}

func TestInstallDoesNotEchoRejectedRequest(t *testing.T) {
	// APISIX returns 400 with a JSON body on validation errors; do not echo
	// it even if it contains request fields. See Admin API, Response Codes.
	const apiKey = "fake-key-do-not-echo"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error_msg":"certificate rejected: fake-key-do-not-echo"}`))
	}))
	defer srv.Close()
	certPEM, keyPEM := testcert.SelfSigned("site.example.test")
	d, err := New(Config{BaseURL: srv.URL, APIKey: apiKey, SSLID: "certpush-site",
		VerifyAddr: "gateway.example.test:9443", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: certPEM, KeyPEM: keyPEM})
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") || strings.Contains(err.Error(), apiKey) {
		t.Fatal("expected clean HTTP 400 without the credential")
	}
}

func TestInstallRefusesRedirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			t.Error("redirect was followed with certificate payload")
			return
		}
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	certPEM, keyPEM := testcert.SelfSigned("site.example.test")
	d, err := New(Config{BaseURL: srv.URL, APIKey: "fake-admin-key", SSLID: "certpush-site",
		VerifyAddr: "gateway.example.test:9443", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: certPEM, KeyPEM: keyPEM})
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("expected safe HTTP 307 error, got %v", err)
	}
}
