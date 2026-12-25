package certpush_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func tlsServer(t *testing.T, certPEM, keyPEM []byte) *httptest.Server {
	t.Helper()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestVerifyMatches(t *testing.T) {
	c, k := testcert.SelfSigned("bmc01.example.com")
	srv := tlsServer(t, c, k)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := certpush.Verify(ctx, srv.Listener.Addr().String(), "bmc01.example.com", c); err != nil {
		t.Fatalf("expected match: %v", err)
	}
}

func TestVerifyMismatch(t *testing.T) {
	served, k := testcert.SelfSigned("bmc01.example.com")
	other, _ := testcert.SelfSigned("bmc01.example.com")
	srv := tlsServer(t, served, k)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := certpush.Verify(ctx, srv.Listener.Addr().String(), "bmc01.example.com", other)
	if err == nil || !strings.Contains(err.Error(), "expected") {
		t.Fatalf("expected mismatch error, got %v", err)
	}
}

func TestFullChain(t *testing.T) {
	c := certpush.Certificate{CertPEM: []byte("A"), ChainPEM: []byte("B\n")}
	if got := string(c.FullChain()); got != "A\nB\n" {
		t.Fatalf("got %q", got)
	}
}
