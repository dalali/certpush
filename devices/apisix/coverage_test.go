package apisix

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type coverageTransport func(*http.Request) (*http.Response, error)

func (f coverageTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAPISIXInvalidCertificateStopsBeforeAdminAPI(t *testing.T) {
	d, err := New(Config{BaseURL: "https://apisix.example.test", APIKey: "fixture-admin-key", SSLID: "fixture",
		VerifyAddr: "listener.example.test:9443", HTTPClient: &http.Client{
			Transport: coverageTransport(func(*http.Request) (*http.Response, error) {
				t.Error("invalid certificate reached the Admin API")
				return nil, errors.New("unused synthetic response")
			}),
		}})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(192, 0, 2, 10)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	ipOnly := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	ipKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	leaf, key := testcert.SelfSigned("site.example.test")
	for _, tc := range []struct {
		name, want string
		pair       certpush.Certificate
	}{
		{"no private key", "private key is required", certpush.Certificate{CertPEM: leaf}},
		{"bad PEM", "invalid leaf certificate", certpush.Certificate{CertPEM: []byte("synthetic invalid PEM"), KeyPEM: key}},
		{"IP without DNS SAN", "DNS SAN for SNI", certpush.Certificate{CertPEM: ipOnly, KeyPEM: ipKey}},
		{"IP without DNS SAN and mismatched key", "DNS SAN for SNI", certpush.Certificate{CertPEM: ipOnly, KeyPEM: key}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := d.Install(t.Context(), tc.pair); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatal("expected the dedicated local validation error")
			}
		})
	}
}

// Synthetic transport and refusal responses for the documented Admin SSL
// resource and authentication header. The response body is not a recording.
// https://apisix.apache.org/docs/apisix/admin-api/#ssl
func TestAPISIXAdminFailurePreservesCancellationAndRedacts(t *testing.T) {
	const fixtureKey = "fixture-admin-key"
	const privateDetail = "synthetic upstream detail"
	leaf, key := testcert.SelfSigned("site.example.test")
	pair := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, tc := range []struct {
		name, want string
		code       int
		cancelled  bool
	}{
		{"wrong admin key", "HTTP 401", http.StatusUnauthorized, false},
		{"transport failure", "SSL resource request failed", 0, false},
		{"cancelled upload", "context canceled", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			d, err := New(Config{BaseURL: "https://apisix.example.test", APIKey: fixtureKey, SSLID: "fixture",
				VerifyAddr: "listener.example.test:9443", HTTPClient: &http.Client{
					Transport: coverageTransport(func(r *http.Request) (*http.Response, error) {
						calls++
						if r.Method != http.MethodPut || r.URL.Path != "/apisix/admin/ssls/fixture" || r.Header.Get("X-API-KEY") != fixtureKey {
							t.Error("unexpected SSL resource request")
						}
						if tc.cancelled {
							cancel()
							return nil, r.Context().Err()
						}
						detail := privateDetail + ": " + fixtureKey
						if tc.code == 0 {
							return nil, errors.New(detail)
						}
						return &http.Response{StatusCode: tc.code, Status: fmt.Sprintf("%d Unauthorized", tc.code),
							Header: make(http.Header), Body: io.NopCloser(strings.NewReader(detail))}, nil
					}),
				}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, pair)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), fixtureKey) ||
				strings.Contains(err.Error(), privateDetail) || calls != 1 || errors.Is(err, context.Canceled) != tc.cancelled {
				t.Fatal("expected one failed request, preserved cancellation, and no upstream text")
			}
		})
	}
}

// The APISIX SSL object uses the "snis" list documented at:
// https://apisix.apache.org/docs/apisix/admin-api/#ssl
func TestAPISIXNormalizesDuplicateSNI(t *testing.T) {
	received := make(chan []string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body sslResource
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error("could not decode the synthetic SSL write")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case received <- body.SNIs:
		default:
			t.Error("unexpected second SSL write")
		}
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-admin-key", SSLID: "fixture",
		VerifyAddr: "listener.example.test:9443", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("API.Example.Test.", "api.example.test", "*.Example.Test", "API.EXAMPLE.TEST")
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if !reflect.DeepEqual(got, []string{"api.example.test", "*.example.test"}) {
			t.Fatalf("unexpected normalized SNI list: %v", got)
		}
	default:
		t.Fatal("missing SSL write")
	}
}
