package certpush

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

// scriptedTLS answers the n-th connection (from 1) with serve(n): a
// certificate to hand out, or nil to hold the connection open without a
// word until the test ends, like a server that stopped answering.
func scriptedTLS(t *testing.T, serve func(n int) *tls.Certificate) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	n := 0
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			n++
			cert := serve(n)
			if cert == nil {
				held = append(held, c)
				mu.Unlock()
				continue
			}
			mu.Unlock()
			go func() {
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}})
				_ = tc.Handshake()
				tc.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func pair(t *testing.T, name string) ([]byte, *tls.Certificate) {
	t.Helper()
	certPEM, keyPEM := testcert.SelfSigned(name)
	p, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, &p
}

func fastVerify(t *testing.T, settle, retry time.Duration) {
	t.Helper()
	oldSettle, oldRetry := verifySettle, verifyRetry
	verifySettle, verifyRetry = settle, retry
	t.Cleanup(func() { verifySettle, verifyRetry = oldSettle, oldRetry })
}

// Once the expected certificate has shown, another one showing again starts
// the wait over: if the old one keeps showing until the deadline, Verify
// fails, even though the expected one was seen once.
func TestVerifyStartsOverWhenAnotherCertificateShowsAgain(t *testing.T) {
	fastVerify(t, 10*time.Second, 50*time.Millisecond)
	wantPEM, want := pair(t, "web.example.test")
	_, old := pair(t, "web.example.test")
	addr := scriptedTLS(t, func(n int) *tls.Certificate {
		if n == 1 {
			return want
		}
		return old // an old worker answers from then on
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	// The last check may be cut short by the deadline on a loaded machine,
	// so the error can be a timeout; what matters is that Verify fails.
	if err := Verify(ctx, addr, "web.example.test", wantPEM); err == nil {
		t.Fatal("Verify succeeded although another certificate was served until the deadline")
	}
}

// The deadline cutting the last check short: after a run of matches it
// counts as a success; without any match it is the error it is.
func TestVerifyDeadlineDuringLastCheck(t *testing.T) {
	fastVerify(t, 10*time.Second, 50*time.Millisecond)
	wantPEM, want := pair(t, "web.example.test")

	t.Run("after a match", func(t *testing.T) {
		// The first handshake shows the certificate; the next one (a second
		// later) hangs until the deadline cuts it short.
		addr := scriptedTLS(t, func(n int) *tls.Certificate {
			if n == 1 {
				return want
			}
			return nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		if err := Verify(ctx, addr, "web.example.test", wantPEM); err != nil {
			t.Fatalf("Verify = %v; the cut-short check after a match should count as success", err)
		}
	})

	t.Run("without a match", func(t *testing.T) {
		addr := scriptedTLS(t, func(int) *tls.Certificate { return nil })
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if err := Verify(ctx, addr, "web.example.test", wantPEM); err == nil {
			t.Fatal("Verify succeeded though the certificate never showed")
		}
	})

	t.Run("after another certificate", func(t *testing.T) {
		oldPEM, old := pair(t, "web.example.test")
		oldLeaf, err := LeafFromPEM(oldPEM)
		if err != nil {
			t.Fatal(err)
		}
		addr := scriptedTLS(t, func(n int) *tls.Certificate {
			switch n {
			case 1:
				return want
			case 2:
				return old
			}
			return nil
		})
		// Allow the second loopback handshake to complete after the
		// verifier's deliberate one-second wait under race-suite load.
		// The third connection still hangs until the synthetic deadline.
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		err = Verify(ctx, addr, "web.example.test", wantPEM)
		if err == nil || !strings.Contains(err.Error(), Fingerprint(oldLeaf)[:16]) || !strings.Contains(err.Error(), "expected") {
			t.Fatalf("Verify did not preserve the actually observed alternate leaf: %v", err)
		}
	})
}

// The deadline cutting a check short must not hide what was seen before it:
// the error is about the certificate that was served, not about the
// connection that was cut off.
func TestVerifyDeadlineKeepsTheEarlierError(t *testing.T) {
	fastVerify(t, 10*time.Second, 50*time.Millisecond)
	wantPEM, _ := pair(t, "web.example.test")
	_, old := pair(t, "web.example.test")
	addr := scriptedTLS(t, func(n int) *tls.Certificate {
		if n == 1 {
			return old
		}
		time.Sleep(3 * time.Second) // hangs past the deadline
		return old
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := Verify(ctx, addr, "web.example.test", wantPEM)
	if err == nil || !strings.Contains(err.Error(), "expected") {
		t.Fatalf("want the error about the other certificate, got %v", err)
	}
}

// A caller that stops the check gets context.Canceled, never a success from
// a match seen so far or the error about a certificate seen earlier.
func TestVerifyCancelledIsNeverAResult(t *testing.T) {
	fastVerify(t, 10*time.Second, 50*time.Millisecond)
	wantPEM, want := pair(t, "web.example.test")
	_, old := pair(t, "web.example.test")
	for name, first := range map[string]*tls.Certificate{"after a match": want, "after another certificate": old} {
		for where, later := range map[string]*tls.Certificate{"between checks": first, "during a check": nil} {
			t.Run(name+", "+where, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				addr := scriptedTLS(t, func(n int) *tls.Certificate {
					if n == 1 {
						time.AfterFunc(1200*time.Millisecond, cancel)
						return first
					}
					return later
				})
				if err := Verify(ctx, addr, "web.example.test", wantPEM); !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v, want context.Canceled", err)
				}
			})
		}
	}
}
