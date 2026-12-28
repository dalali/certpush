package certpush_test

import (
	"context"
	"crypto/tls"
	"net"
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

func TestServedSNI(t *testing.T) {
	pem, key := testcert.SelfSigned("app.example.test")
	pair, err := tls.X509KeyPair(pem, key)
	if err != nil {
		t.Fatal(err)
	}
	names := make(chan string, 4)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			names <- hello.ServerName
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ipAddr := srv.Listener.Addr().String()
	_, port, err := net.SplitHostPort(ipAddr)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ label, addr, serverName, want string }{
		{"wildcard at DNS address", net.JoinHostPort("localhost", port), "*.example.test", "localhost"},
		{"wildcard at IP address", ipAddr, "*.example.test", ""},
		{"explicit name at IP address", ipAddr, "app.example.test", "app.example.test"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := certpush.Served(ctx, tc.addr, tc.serverName); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-names:
				if got != tc.want {
					t.Fatalf("SNI = %q; want %q", got, tc.want)
				}
			case <-ctx.Done():
				t.Fatal("did not observe ClientHello")
			}
		})
	}
}

func TestFullChain(t *testing.T) {
	c := certpush.Certificate{CertPEM: []byte("A"), ChainPEM: []byte("B\n")}
	if got := string(c.FullChain()); got != "A\nB\n" {
		t.Fatalf("got %q", got)
	}
}
