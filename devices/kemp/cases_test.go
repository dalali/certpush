package kemp

import (
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// A power cut during an upload can leave a certificate that can't be read, and
// from then on a list of certificates that isn't one. The next run has to
// repair that, for this name and with nothing but the same call.
func TestAfterATornUpload(t *testing.T) {
	e := devtest.Start(t, "kemp", fakedev.Options{})
	d, first := fromEnv(t), devtest.Issue(true)
	if err := devtest.Install(d, first); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, first)
	if err := e.SetFaults("power-cut"); err != nil {
		t.Fatal(err)
	}
	if err := devtest.Install(d, devtest.Issue(false)); !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal("the run with the power cut: ", err)
	}
	nothing := func(when string) {
		t.Helper()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", d.Address(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // a fake
		if err == nil {
			c.Close()
			t.Fatal("the TLS handshake works ", when)
		}
	}
	nothing("after the power cut")
	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	// Another name isn't there, and nothing tells so: it stays a refusal.
	t.Setenv("CERTPUSH_KEMP_CERT_NAME", "another")
	if err := devtest.Install(fromEnv(t), devtest.Issue(true)); err == nil || !strings.Contains(err.Error(), "addcert: HTTP 422") {
		t.Fatal("a new name while there is no list: ", err)
	}
	nothing("after the run with another name")
	for _, rsa := range []bool{true, false} {
		c := devtest.Issue(rsa)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal("the run after it: ", err)
		}
		if n := devtest.Serves(t, d, c); n != 2 {
			t.Fatalf("%d certificates served, want 2", n)
		}
	}
	if err := devtest.Install(fromEnv(t), devtest.Issue(true)); err != nil {
		t.Fatal("a new name once the list is back: ", err)
	}
}

func TestAPISwitchedOff(t *testing.T) {
	e := devtest.Start(t, "kemp", fakedev.Options{})
	d, first := fromEnv(t), devtest.Issue(true)
	if err := devtest.Install(d, first); err != nil {
		t.Fatal(err)
	}
	if err := e.SetFaults("api-off"); err != nil {
		t.Fatal(err)
	}
	err := devtest.Install(d, devtest.Issue(true))
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatal(err)
	}
	devtest.Serves(t, d, first)
}

// A name that no virtual service uses is taken, and the service goes on with
// its own certificate: only the check after the install can tell.
func TestNamesNoServiceUses(t *testing.T) {
	devtest.Start(t, "kemp", fakedev.Options{})
	d, first := fromEnv(t), devtest.Issue(true)
	if err := devtest.Install(d, first); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"shop.example.com", strings.Repeat("a", 64)} {
		t.Setenv("CERTPUSH_KEMP_CERT_NAME", name)
		for range 2 { // the first adds it, the second replaces it
			c := devtest.Issue(true)
			if err := devtest.Install(fromEnv(t), c); err != nil {
				t.Fatalf("%d letters: %v", len(name), err)
			}
			if err := devtest.Verify(t.Context(), d.Address(), devtest.Domain, c.CertPEM); err == nil {
				t.Error("the check passed although another certificate is served")
			}
		}
		devtest.Serves(t, d, first)
	}
}
