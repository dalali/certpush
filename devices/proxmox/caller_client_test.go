package proxmox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// A caller's own HTTP client must refuse a redirect to another host, as the
// default client does, so credentials and keys never follow it there.
func TestCallerClientRefusesRedirectToOtherHost(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	d, err := New(Config{BaseURL: srv.URL, Node: "pve01", TokenID: "certpush@pve!test", TokenSecret: "token", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("device.example.com")
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil {
		t.Fatal("Install succeeded through a redirect to another host")
	}
	t.Logf("Install error: %v", err)
	if n := hits.Load(); n != 0 {
		t.Fatalf("the other host got %d requests; want 0", n)
	}
}
