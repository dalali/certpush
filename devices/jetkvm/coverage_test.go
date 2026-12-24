package jetkvm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestInvalidConfiguration(t *testing.T) {
	badCA := filepath.Join(t.TempDir(), "not-a-certificate.pem")
	if err := os.WriteFile(badCA, []byte("synthetic invalid CA contents"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want string
		cfg        Config
	}{
		{"token", "valid Admin API token", Config{BaseURL: "https://kvm.example.test", AdminToken: "synthetic bad token"}},
		{"port", "invalid HTTPS port", Config{BaseURL: "https://kvm.example.test:65536", AdminToken: token}},
		{"missing CA", "could not read", Config{BaseURL: "https://kvm.example.test", AdminToken: token, CAFile: badCA + ".missing"}},
		{"invalid CA", "no usable PEM certificates", Config{BaseURL: "https://kvm.example.test", AdminToken: token, CAFile: badCA}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(tc.cfg)
			if d != nil || err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), badCA) {
				t.Fatalf("wanted a sanitized configuration error for %s", tc.name)
			}
		})
	}
	d, err := New(Config{BaseURL: "https://kvm.example.test/", AdminToken: token})
	if err != nil || d.Address() != "kvm.example.test:443" {
		t.Fatal("expected the default port for a valid HTTPS origin")
	}
}

func TestValidationAndCancellationDoNotDispatch(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("a locally rejected install must not send an HTTP request")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer s.Close()
	d := trusted(t, s)

	wrongKey := bundle(t)
	wrongKey.KeyPEM = bundle(t).KeyPEM
	if err := d.Install(context.Background(), wrongKey); err == nil || !strings.Contains(err.Error(), "matching private key") {
		t.Fatal("expected a key-pair validation error before dispatch")
	}

	wrongName := bundle(t)
	wrongName.CertPEM, wrongName.KeyPEM = testcert.SelfSigned("another-host.example.test")
	if err := d.Install(context.Background(), wrongName); err == nil || !strings.Contains(err.Error(), "match the HTTPS admin hostname") {
		t.Fatal("expected a hostname validation error before dispatch")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.Install(ctx, bundle(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("wanted context.Canceled, got %v", err)
	}
}

func TestInvalidReplyDoesNotExposeItsContents(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"missing result", `{"jsonrpc":"2.0","id":1,"echo":"` + token + `"}`, "missing JSON-RPC result"},
		{"oversized", `{"jsonrpc":"2.0","id":1,"result":"` + token + strings.Repeat("x", 64<<10) + `"}`, "invalid JSON-RPC response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			}))
			defer s.Close()
			err := trusted(t, s).Install(context.Background(), bundle(t))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), token) {
				t.Fatalf("wanted a fixed error for %s", tc.name)
			}
		})
	}
}
