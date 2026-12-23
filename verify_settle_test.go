package certpush

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

// A server that reloads like pveproxy: right after the new certificate
// first shows, an old worker still hands out the old one on the next
// connection. Verify must not stop at the first good handshake.
func TestVerifyWaitsForOldWorkers(t *testing.T) {
	oldSettle, oldRetry := verifySettle, verifyRetry
	verifySettle, verifyRetry = 1500*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { verifySettle, verifyRetry = oldSettle, oldRetry })

	newPEM, newKey := testcert.SelfSigned("pve.example.com")
	oldPEM, oldKey := testcert.SelfSigned("pve.example.com")
	newPair, err := tls.X509KeyPair(newPEM, newKey)
	if err != nil {
		t.Fatal(err)
	}
	oldPair, err := tls.X509KeyPair(oldPEM, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	n := 0
	// Handshake 1: new, 2: old (an old worker), then new from then on.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		n++
		if n == 2 {
			return &oldPair, nil
		}
		return &newPair, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _ = c.(*tls.Conn).Handshake(); c.Close() }(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := Verify(ctx, ln.Addr().String(), "pve.example.com", newPEM); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	// 1 new, 2 old (start over), 3 new, then about a second of new ones
	// before the settle time has passed.
	if n < 4 {
		t.Fatalf("Verify returned after %d handshake(s); it should have seen the old certificate and checked again", n)
	}
}
