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

// The device may be back only just before the time is up.
func TestWithinDeadlineDuringMatches(t *testing.T) {
	cert, key := testcert.SelfSigned("new.example.com")
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	base := changing(t, func(int64) []byte { return cert }, map[string]tls.Certificate{string(cert): pair})
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := Within(ctx, 30*time.Second, base, cert, errors.New("answer lost")); err != nil {
		t.Fatal(err)
	}
}
