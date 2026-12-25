package vcenter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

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

	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSignedRSA("device.example.com")
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil {
		t.Fatal("Install succeeded through a redirect to another host")
	}
	t.Logf("Install error: %v", err)
	if n := hits.Load(); n != 0 {
		t.Fatalf("the other host got %d requests; want 0", n)
	}
}

// A cancelled Install must return soon even when the caller's client has no
// timeout and the logout at the end never gets an answer.
func TestCancelledInstallReturnsDespiteHangingLogout(t *testing.T) {
	release, replacing := make(chan struct{}), make(chan struct{})
	var logouts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/session":
			_, _ = w.Write([]byte(`"fake-session"`))
		case r.Method == http.MethodPut:
			close(replacing)
			select { // the replace hangs until the caller gives up
			case <-r.Context().Done():
			case <-release:
			}
		case r.Method == http.MethodDelete:
			logouts.Add(1)
			<-release // the logout never answers
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // runs first, so Close can finish

	client := srv.Client()
	client.Timeout = 0
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: client, logoutWait: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	// Cancelled once the replace is under way, so the session is open.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-replacing
		cancel()
	}()
	leaf, key := testcert.SelfSignedRSA("device.example.com")
	done := make(chan error, 1)
	go func() { done <- d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key}) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a cancelled Install reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Install did not return after the cancel while the logout hung")
	}
	if logouts.Load() != 1 {
		t.Fatalf("want one logout try after the cancel, got %d", logouts.Load())
	}
}
