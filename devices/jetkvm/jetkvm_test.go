package jetkvm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

const token = "synthetic-admin-token"

func bundle(t *testing.T) certpush.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return certpush.Certificate{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key})}
}

func trusted(t *testing.T, s *httptest.Server) *Device {
	t.Helper()
	file := filepath.Join(t.TempDir(), "fixtures.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{BaseURL: s.URL, AdminToken: token, CAFile: file})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestInstallAndRenew(t *testing.T) {
	first, next := bundle(t), bundle(t)
	want := []certpush.Certificate{first, next}
	var calls atomic.Int32
	// Protocol and Classic method: https://github.com/jetkvm/kvm/blob/release/0.5.12/API.md
	// The fixed custom slot is overwritten: https://github.com/jetkvm/kvm/blob/release/0.5.12/web_tls.go
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		var call rpcRequest
		if i >= len(want) || r.Method != http.MethodPost || r.URL.Path != "/api/rpc" ||
			r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Content-Type") != "application/json" ||
			json.NewDecoder(r.Body).Decode(&call) != nil {
			t.Error("unexpected HTTP RPC request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		expected := customCert{ChainPEM: string(want[i].FullChain()), KeyPEM: string(want[i].KeyPEM), Kind: "custom"}
		if call.JSONRPC != "2.0" || call.ID != 1 || call.Method != "setTLSState" ||
			len(call.Params) != 1 || call.Params["state"] != expected {
			t.Error("unexpected TLS state payload")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":null}`)
	}))
	defer s.Close()
	d := trusted(t, s)
	if d.Name() != "jetkvm" || d.Address() != strings.TrimPrefix(s.URL, "https://") {
		t.Fatal("wrong provider identity or verification address")
	}
	for _, cert := range want {
		if err := d.Install(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("wanted two calls to the same TLS slot")
	}
}

func TestErrorsDoNotRevealSecrets(t *testing.T) {
	for name, tc := range map[string]struct {
		status     int
		body, want string
	}{
		"authentication": {401, token, "HTTP 401"},
		"RPC rejects":    {200, `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"synthetic-admin-token"}}`, "JSON-RPC code -32603"},
		"mismatching ID": {200, `{"jsonrpc":"2.0","id":2,"result":null}`, "invalid JSON-RPC response"},
	} {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer s.Close()
			err := trusted(t, s).Install(context.Background(), bundle(t))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), token) {
				t.Fatal("wanted a sanitized upstream error")
			}
		})
	}
}

func TestTransportRejectsCleartextUntrustedAndRedirected(t *testing.T) {
	if d, err := New(Config{BaseURL: "http://127.0.0.1", AdminToken: token}); err == nil || d != nil {
		t.Fatal("cleartext must not be supported")
	}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/rpc" {
			t.Error("redirect was followed")
			return
		}
		http.Redirect(w, r, "/not-rpc", http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	d, err := New(Config{BaseURL: s.URL, AdminToken: token})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), bundle(t)); err == nil || !strings.Contains(err.Error(), "server trust") {
		t.Fatal("untrusted HTTPS must fail")
	}
	if err := trusted(t, s).Install(context.Background(), bundle(t)); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatal("redirect must fail")
	}
}
