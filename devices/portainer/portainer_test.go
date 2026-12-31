package portainer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const fixtureToken = "synthetic-admin-token"

func certificate(name string) certpush.Certificate {
	leaf, key := testcert.SelfSigned(name)
	chain, _ := testcert.SelfSigned("issuer.example.test")
	return certpush.Certificate{CertPEM: leaf, KeyPEM: key, ChainPEM: chain}
}

func TestInstallAndRenew(t *testing.T) {
	requests := make(chan map[string]string, 2)
	// Swagger SSLUpdate and its implementation document the two raw PEM
	// fields, optional HTTPEnabled, and a no-content success:
	// https://github.com/portainer/portainer/blob/2.39.0/api/http/handler/ssl/ssl_update.go
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/panel/api/ssl" ||
			r.Header.Get("X-API-Key") != fixtureToken || r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected SSL update method, path or headers")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error("could not decode SSL update")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case requests <- body:
		default:
			t.Error("unexpected extra request")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer s.Close()

	d, err := New(Config{BaseURL: s.URL + "/panel/", APIKey: fixtureToken, HTTPClient: s.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "portainer" || d.Address() != strings.TrimPrefix(s.URL, "https://") {
		t.Fatalf("unexpected device name or verification address")
	}
	for _, name := range []string{"first.example.test", "renewed.example.test"} {
		want := certificate(name)
		if err := d.Install(context.Background(), want); err != nil {
			t.Fatal(err)
		}
		select {
		case body := <-requests:
			if len(body) != 2 || body["Cert"] != string(want.FullChain()) || body["Key"] != string(want.KeyPEM) {
				t.Fatal("wanted only full Cert chain and matching Key, without changing HTTP settings")
			}
		default:
			t.Fatal("missing certificate update")
		}
	}
}

func TestAPIErrorDoesNotEchoPayload(t *testing.T) {
	pair := certificate("panel.example.test")
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(fixtureToken + string(pair.KeyPEM)))
	}))
	defer s.Close()
	d, err := New(Config{BaseURL: s.URL, APIKey: fixtureToken, HTTPClient: s.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), pair); !errors.Is(err, certpush.ErrOutcomeUnknown) ||
		!strings.Contains(err.Error(), "HTTP 500") || strings.Contains(err.Error(), fixtureToken) || strings.Contains(err.Error(), string(pair.KeyPEM)) {
		t.Fatal("expected the HTTP status alone, without the token or private key")
	}
}

func TestRefusesRedirect(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("sensitive request followed redirect")
	}))
	defer target.Close()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	d, err := New(Config{BaseURL: s.URL, APIKey: fixtureToken, HTTPClient: s.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certificate("panel.example.test")); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("want refused redirect, got %v", err)
	}
}

func TestConfigAndInvalidPair(t *testing.T) {
	t.Setenv("CERTPUSH_PORTAINER_URL", "https://panel.example.test")
	t.Setenv("CERTPUSH_PORTAINER_API_KEY", fixtureToken)
	cfg, err := ConfigFromEnv()
	if err != nil || cfg.APIKey != fixtureToken {
		t.Fatal("could not load settings")
	}
	d, err := New(cfg)
	if err != nil || d.Address() != "panel.example.test:443" {
		t.Fatalf("want default HTTPS address, got %v", err)
	}
	if err := d.Install(context.Background(), certpush.Certificate{}); err == nil || !strings.Contains(err.Error(), "matching PEM private key") {
		t.Fatalf("want invalid pair rejected before any request, got %v", err)
	}
	cfg.BaseURL = "http://panel.example.test:9000"
	if _, err := New(cfg); err == nil {
		t.Fatal("cleartext API accepted")
	}
}
