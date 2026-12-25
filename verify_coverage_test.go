package certpush_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestServedChainPreservesLeafAndIntermediateOrder(t *testing.T) {
	const name = "fixture.example.test"
	leaf, intermediate, key := testcert.Issued(false, name)
	bundle := certpush.Certificate{CertPEM: leaf, ChainPEM: intermediate}
	pair, err := tls.X509KeyPair(bundle.FullChain(), key)
	if err != nil {
		t.Fatal(err)
	}
	var sniMatched atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		sniMatched.Store(hello.ServerName == name)
		return &pair, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := certpush.ServedChain(ctx, srv.Listener.Addr().String(), name)
	if err != nil {
		t.Fatal(err)
	}
	if !sniMatched.Load() {
		t.Fatal("TLS connection omitted the requested server name")
	}
	if len(got) != 2 {
		t.Fatalf("received %d certificates, want leaf and intermediate", len(got))
	}
	for i, want := range [][]byte{leaf, intermediate} {
		cert, err := certpush.LeafFromPEM(want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[i].Raw, cert.Raw) {
			t.Fatalf("different certificate in chain at position %d", i)
		}
	}
}

func TestVerifyKeepsContextCancellation(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	srv := tlsServer(t, leaf, key)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := certpush.Verify(ctx, srv.Listener.Addr().String(), "fixture.example.test", leaf); !errors.Is(err, context.Canceled) {
		t.Fatalf("verify error = %v, want wrapped cancellation", err)
	}
}

func TestLeafFromPEMSkipsNonCertificateBlocks(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	original, err := certpush.LeafFromPEM(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certpush.LeafFromPEM(key); err == nil {
		t.Fatal("private-key-only PEM treated as a certificate")
	}
	combined := append(bytes.Clone(key), leaf...)
	got, err := certpush.LeafFromPEM(combined)
	if err != nil || !bytes.Equal(got.Raw, original.Raw) {
		t.Fatalf("failed to find certificate after a different PEM type: %v", err)
	}
}
