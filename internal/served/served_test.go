package served

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

func TestWithin(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	mine := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	other, _ := testcert.SelfSigned("other.example.com")
	failed := errors.New("answer lost")
	if err := Within(context.Background(), 10*time.Second, base, mine, failed); err != nil {
		t.Fatal(err)
	}
	err := Within(context.Background(), 100*time.Millisecond, base, other, failed)
	if !errors.Is(err, failed) || !strings.Contains(err.Error(), "isn't served") {
		t.Fatal(err)
	}
	if err := Within(context.Background(), time.Second, base, []byte("x"), failed); !errors.Is(err, failed) {
		t.Fatal(err)
	}
}

// changing serves what pick returns for the nth connection, from 1.
func changing(t *testing.T, pick func(n int64) []byte, pairs map[string]tls.Certificate) *url.URL {
	t.Helper()
	var n atomic.Int64
	srv := httptest.NewUnstartedServer(nil)
	srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{pairs[string(pick(n.Add(1)))]}}, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return base
}

// A web server that reloads can show the new certificate once and then the
// old one again. One match isn't enough.
func TestWithinWantsARunOfMatches(t *testing.T) {
	failed := errors.New("answer lost")
	pairs := map[string]tls.Certificate{}
	newPair := func(name string) []byte {
		cert, key := testcert.SelfSigned(name)
		p, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		pairs[string(cert)] = p
		return cert
	}
	fresh, old := newPair("new.example.com"), newPair("old.example.com")

	t.Run("old one comes back for good", func(t *testing.T) {
		base := changing(t, func(n int64) []byte {
			if n == 2 {
				return fresh
			}
			return old
		}, pairs)
		if err := Within(context.Background(), 1500*time.Millisecond, base, fresh, failed); !errors.Is(err, failed) {
			t.Fatalf("one match counted as served: %v", err)
		}
	})
	t.Run("settles after going back and forth", func(t *testing.T) {
		var seen atomic.Int64
		base := changing(t, func(n int64) []byte {
			seen.Store(n)
			if n < 6 && n%2 == 1 {
				return old
			}
			return fresh
		}, pairs)
		if err := Within(context.Background(), 3*time.Second, base, fresh, failed); err != nil {
			t.Fatal(err)
		}
		if seen.Load() < 8 {
			t.Fatalf("stopped after %d checks", seen.Load())
		}
	})
	t.Run("cancelled during the matches", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		base := changing(t, func(n int64) []byte {
			if n == 3 {
				cancel()
			}
			return fresh
		}, pairs)
		err := Within(ctx, 30*time.Second, base, fresh, failed)
		if !errors.Is(err, failed) || !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

// serving starts a server with one certificate that calls before for each
// connection, counted from 1.
func serving(t *testing.T, before func(n int64)) (*url.URL, []byte) {
	t.Helper()
	cert, key := testcert.SelfSigned("new.example.com")
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	base := changing(t, func(int64) []byte {
		before(n.Add(1))
		return cert
	}, map[string]tls.Certificate{string(cert): pair})
	return base, cert
}

// One match and then a server that hangs until the time is up confirms
// nothing.
func TestWithinMatchThenStalledCheck(t *testing.T) {
	stop := make(chan struct{})
	base, cert := serving(t, func(n int64) {
		if n > 1 {
			<-stop
		}
	})
	t.Cleanup(func() { close(stop) }) // runs before the server's Close
	failed := errors.New("answer lost")
	start := time.Now()
	if err := Within(context.Background(), 600*time.Millisecond, base, cert, failed); !errors.Is(err, failed) {
		t.Fatalf("one match counted as served: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
}

// The caller's deadline before the check is over is an error, and both
// errors can be told apart.
func TestWithinCallersDeadlineDuringMatches(t *testing.T) {
	base, cert := serving(t, func(int64) {})
	failed := errors.New("answer lost")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	err := Within(ctx, 30*time.Second, base, cert, failed)
	if !errors.Is(err, failed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

// A server that is back only just before the wait is over still gets the
// whole check.
func TestWithinLateServer(t *testing.T) {
	fresh, old := []byte(nil), []byte(nil)
	pairs := map[string]tls.Certificate{}
	for _, c := range []struct {
		name string
		to   *[]byte
	}{{"new.example.com", &fresh}, {"old.example.com", &old}} {
		cert, key := testcert.SelfSigned(c.name)
		p, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		pairs[string(cert)], *c.to = p, cert
	}
	const wait = 1500 * time.Millisecond
	start := time.Now()
	base := changing(t, func(int64) []byte {
		if time.Since(start) < wait*8/10 {
			return old
		}
		return fresh
	}, pairs)
	if err := Within(context.Background(), wait, base, fresh, errors.New("answer lost")); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < wait*8/10+wait/3 {
		t.Fatalf("done after %v, before the whole check", d)
	}
}
