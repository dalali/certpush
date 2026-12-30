package portainer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// The Portainer API authenticates requests using an access token over HTTPS:
// https://docs.portainer.io/api/access
// These tests model client-side transport outcomes, not server responses.
func TestInstallReportsAnUnconfirmedUpload(t *testing.T) {
	const transportDetail = "unpublished fixture transport detail"
	for _, tc := range []struct {
		name   string
		cancel bool
	}{
		{name: "no response"},
		{name: "canceled after starting upload", cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			client := &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodPut || r.URL.Scheme != "https" || r.Header.Get("X-API-Key") != fixtureToken {
					t.Error("unexpected upload method, scheme, or authorization header")
				}
				if r.Body != nil {
					_ = r.Body.Close()
				}
				if tc.cancel {
					cancel()
					return nil, r.Context().Err()
				}
				return nil, errors.New(transportDetail)
			})}
			d, err := New(Config{BaseURL: "https://panel.example.test", APIKey: fixtureToken, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certificate("panel.example.test"))
			if tc.cancel {
				if !errors.Is(err, context.Canceled) {
					t.Error("upload error did not preserve cancellation")
				}
			} else if err == nil || !strings.Contains(err.Error(), "upload did not return a response") ||
				strings.Contains(err.Error(), transportDetail) || strings.Contains(err.Error(), fixtureToken) {
				t.Error("expected an unconfirmed result without fixture transport details")
			}
			if calls != 1 {
				t.Errorf("upload calls = %d, want 1", calls)
			}
		})
	}
}

func TestDroppedUploadChecksExactLeafWithoutReplay(t *testing.T) {
	const name = "panel.example.test"
	old := certificate(name)
	wanted := certificate(name)
	oldPair, err := tls.X509KeyPair(old.CertPEM, old.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	newPair, err := tls.X509KeyPair(wanted.CertPEM, wanted.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, switched := range []bool{false, true} {
		caseName := "listener unchanged"
		if switched {
			caseName = "expected leaf is served"
		}
		t.Run(caseName, func(t *testing.T) {
			var seen atomic.Int32
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen.Add(1)
				if r.URL.Path != "/api/ssl" || r.Method != http.MethodPut {
					t.Error("unexpected upload")
				}
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
			}))
			s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				pair := oldPair
				if switched && seen.Load() > 0 {
					pair = newPair
				}
				return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
			}}
			s.StartTLS()
			defer s.Close()

			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(old.CertPEM) {
				t.Fatal("could not load fixture trust")
			}
			c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: name,
			}}}
			d, err := New(Config{BaseURL: s.URL, APIKey: fixtureToken, HTTPClient: c})
			if err != nil {
				t.Fatal(err)
			}
			d.settle = 150 * time.Millisecond
			if switched {
				d.settle = time.Second
			}
			err = d.Install(t.Context(), wanted)
			if (err == nil) != switched {
				t.Fatalf("unexpected confirmation: %v", err)
			}
			if !switched && (!errors.Is(err, certpush.ErrOutcomeUnknown) || !httpx.ConnectionDropped(err)) {
				t.Error("failed exact-leaf confirmation lost the uncertain upload cause")
			}
			if seen.Load() != 1 {
				t.Fatal("upload was replayed")
			}
		})
	}
}
