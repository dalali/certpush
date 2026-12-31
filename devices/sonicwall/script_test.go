package sonicwall

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/httpx"
)

func TestFullScript(t *testing.T) {
	fromEnv := func(t *testing.T) certpush.Device {
		t.Helper()
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		cfg.settle = 10 * time.Second
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, variant := range []string{"7.0", "7.3"} {
		t.Run(variant, func(t *testing.T) {
			devtest.Script{
				Name: "sonicwall", OutcomeIssue: 596,
				Options: fakedev.Options{Variant: variant},
				Build:   fromEnv,
				Secrets: []string{"certpush-fake"},
				Failures: []devtest.Failure{
					{Name: "wrong password", Env: map[string]string{"CERTPUSH_SONICWALL_PASSWORD": "wrong-secret"}, Want: "E_UNAUTHORIZED"},
					{Name: "another admin configuring", Fault: "admin-busy", Want: "another administrator is in configuration mode"},
					{Name: "someone else's pending changes", Fault: "foreign-pending", Want: "changes not made by certpush"},
					{Name: "import refused", Fault: "import", Want: "import certpush-"},
					{Name: "commit refused", Fault: "commit", Want: "the commit failed"},
					{Name: "restart needed", Fault: "restart-needed", Want: "restart_required=APPLIANCE"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "does not match"},
				},
			}.Run(t)
		})
	}
	// The web server drops the connection instead of answering the commit.
	t.Run("commit answer lost", func(t *testing.T) {
		e := devtest.Start(t, "sonicwall", fakedev.Options{Faults: []string{"commit-cut"}})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
		// The same, but the commit did not take effect either.
		if err := e.SetFaults("commit-lost"); err != nil {
			t.Fatal(err)
		}
		err := devtest.Install(d, devtest.Issue(true))
		if !httpx.ConnectionDropped(err) || !strings.Contains(err.Error(), "still uses another certificate") {
			t.Fatalf("got %v", err)
		}
		devtest.Serves(t, d, c)
	})
	// The same where SonicOS doesn't return the certificate's name: only the
	// served certificate tells.
	t.Run("commit answer lost, name hidden", func(t *testing.T) {
		e := devtest.Start(t, "sonicwall", fakedev.Options{Faults: []string{"commit-cut", "name-hidden"}})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		if !devtest.Now(t, d).Equal(leafOf(t, c)) {
			t.Fatal("reported success while the old certificate was served")
		}
		if err := e.SetFaults("commit-lost", "name-hidden"); err != nil {
			t.Fatal(err)
		}
		err := devtest.Install(d, devtest.Issue(true))
		if err == nil || !strings.Contains(err.Error(), "serves another certificate") {
			t.Fatalf("got %v", err)
		}
		devtest.Serves(t, d, c)
	})
	// A run imports the certificate and stops there. The next one can't import
	// it again and can't check the one that is there, so it stops and says so.
	// A new certificate goes in.
	t.Run("imported by an earlier run", func(t *testing.T) {
		e := devtest.Start(t, "sonicwall", fakedev.Options{Variant: "7.3", Faults: []string{"commit"}})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err == nil {
			t.Fatal("the commit was refused, but the install reported success")
		}
		if err := e.SetFaults(); err != nil {
			t.Fatal(err)
		}
		if err := devtest.Install(d, c); err == nil || !strings.Contains(err.Error(), "if an interrupted run left it there") {
			t.Fatalf("got %v", err)
		}
		c = devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	})
	// Nobody holds configuration mode, but the login starts outside it.
	t.Run("starts outside configuration mode", func(t *testing.T) {
		devtest.Start(t, "sonicwall", fakedev.Options{Variant: "7.3", Faults: []string{"non-config"}})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	})
	// The new certificate's name is known a moment after its import.
	t.Run("name known late", func(t *testing.T) {
		devtest.Start(t, "sonicwall", fakedev.Options{Faults: []string{"name-late"}})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	})
	// The commit names a restart although the certificate is served already.
	t.Run("restart named, certificate served", func(t *testing.T) {
		devtest.Start(t, "sonicwall", fakedev.Options{Faults: []string{"restart-named"}})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	})
	t.Run("override", func(t *testing.T) {
		devtest.Start(t, "sonicwall", fakedev.Options{Faults: []string{"admin-busy"}})
		t.Setenv("CERTPUSH_SONICWALL_OVERRIDE", "true")
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	})
}

func leafOf(t *testing.T, c certpush.Certificate) *x509.Certificate {
	t.Helper()
	leaf, err := certpush.LeafFromPEM(c.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}
