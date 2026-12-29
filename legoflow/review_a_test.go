package legoflow

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certificate"
)

// ariLikeLetsEncrypt answers like Let's Encrypt's renewal info: the window
// opens two thirds into a certificate's life. It is kept short so that
// lego's random pick inside it doesn't decide the test.
func ariLikeLetsEncrypt(c *x509.Certificate) (*certificate.RenewalInfoResponse, error) {
	life := c.NotAfter.Sub(c.NotBefore)
	start := c.NotBefore.Add(life * 2 / 3)
	return &certificate.RenewalInfoResponse{RenewalInfoResponse: acme.RenewalInfoResponse{
		SuggestedWindow: acme.Window{Start: start, End: start.Add(time.Second)},
	}}, nil
}

// A device that never takes its certificate, with the CA's renewal window
// open for the one it serves, gets one order a week, not one a run.
func TestRunNotServedPauseHoldsWhileRenewalWindowIsOpen(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	h.acme.ari = ariLikeLetsEncrypt
	// 90-day certificate, 30 days left: the window opened today.
	_, dev.served = h.ca.issue(t, t0.Add(-60*24*time.Hour-time.Hour), 90*24*time.Hour, "pve01.example.com")
	dev.installErr = errors.New("disk full")
	for i := 0; i < 13; i++ { // twice a day for six and a half days
		h.now = t0.Add(time.Duration(i) * 12 * time.Hour)
		_, _ = Run(context.Background(), dev, h.opts())
	}
	if len(h.acme.orders) != 1 {
		t.Fatalf("orders in a week = %d, want 1 (Let's Encrypt allows 5 duplicates a week)", len(h.acme.orders))
	}
	h.now = t0.Add(7*24*time.Hour + time.Hour)
	_, _ = Run(context.Background(), dev, h.opts())
	if len(h.acme.orders) != 2 {
		t.Fatalf("after a week: orders = %d, want 2", len(h.acme.orders))
	}
}

// After a run against the staging CA, the same run against production
// replaces the untrusted staging certificate instead of calling it not due.
func TestRunProductionReplacesStagingCertificate(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	trusted := h.acme.ca
	h.acme.ca = newTestCA(t) // staging: not in the trust store
	o := h.opts()
	o.CADirURL = "https://acme-staging.example/directory"
	if res, err := Run(context.Background(), dev, o); err != nil || !res.Renewed {
		t.Fatalf("staging run: %+v %v", res, err)
	}
	h.acme.ca = trusted
	h.now = t0.Add(time.Hour)
	res, err := Run(context.Background(), dev, h.opts())
	if err != nil || !res.Renewed {
		t.Fatalf("production run after staging: want a new certificate, got %+v %v", res, err)
	}
	h.now = t0.Add(2 * time.Hour)
	if res, err := Run(context.Background(), dev, h.opts()); err != nil || res.Renewed {
		t.Fatalf("production run again: want not due, got %+v %v", res, err)
	}
	if len(h.acme.orders) != 2 {
		t.Fatalf("orders = %d, want 2", len(h.acme.orders))
	}
}

// State an older version wrote under the default CA's names after a run
// with --staging: the production run replaces the staging certificate.
func TestRunProductionReplacesStagingCertificateFromOldState(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	trusted := h.acme.ca
	h.acme.ca = newTestCANamed(t, "(STAGING) Test Root") // named like staging
	// Older versions kept staging under the plain names, as the default CA.
	if res, err := Run(context.Background(), dev, h.opts()); err != nil || !res.Renewed {
		t.Fatalf("old staging run: %+v %v", res, err)
	}
	h.acme.ca = trusted
	h.now = t0.Add(time.Hour)
	res, err := Run(context.Background(), dev, h.opts())
	if err != nil || !res.Renewed {
		t.Fatalf("production run over old staging state: want a new certificate, got %+v %v", res, err)
	}
	h.now = t0.Add(2 * time.Hour)
	if res, err := Run(context.Background(), dev, h.opts()); err != nil || res.Renewed {
		t.Fatalf("production run again: want not due, got %+v %v", res, err)
	}
}

// Under the default CA, a certificate certpush installed keeps counting when
// the device serves it without its intermediate, or the machine running
// certpush has no usual trust list: one order, not one a run.
func TestRunNoReorderWhenTrustCantBeChecked(t *testing.T) {
	for name, roots := range map[string]bool{"device leaves out the intermediate": true, "no trust list": false} {
		t.Run(name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
			h := newHarness(t, func() []byte { return dev.served })
			h.acme.ca = newTestCANamed(t, "Production-like CA")
			if roots {
				trustRoots = x509.NewCertPool() // the issuer isn't a root: like a missing intermediate
			} else {
				trustRoots = nil
			}
			for i := 0; i < 84; i++ { // six weeks, twice a day
				h.now = t0.Add(time.Duration(i) * 12 * time.Hour)
				if _, err := Run(context.Background(), dev, h.opts()); err != nil {
					t.Fatalf("run %d: %v", i, err)
				}
			}
			if len(h.acme.orders) != 1 {
				t.Fatalf("orders in six weeks = %d, want 1", len(h.acme.orders))
			}
		})
	}
}

// An old state from another test CA (not named like staging) isn't replaced
// at once: it counts until it is due, like any certificate certpush
// installed.
func TestIssuedByStaging(t *testing.T) {
	staging, _ := newTestCANamed(t, "(STAGING) Pretend Root").issue(t, t0, 90*24*time.Hour, "a.example.com")
	other, _ := newTestCANamed(t, "Pebble Intermediate CA").issue(t, t0, 90*24*time.Hour, "a.example.com")
	if !issuedByStaging(staging) || issuedByStaging(other) {
		t.Fatalf("staging %v, other %v", issuedByStaging(staging), issuedByStaging(other))
	}
}

// appliesThenFails installs the certificate and then reports an error, like
// a device whose answer was lost after the change took effect.
type appliesThenFails struct {
	fakeUploader
	err error // what the install ends with; a lost answer when nil
}

func (d *appliesThenFails) Install(ctx context.Context, c certpush.Certificate) error {
	if err := d.fakeUploader.Install(ctx, c); err != nil {
		return err
	}
	if d.err != nil {
		return d.err
	}
	return fmt.Errorf("fake: the answer was lost after the certificate was put in place: %w", io.ErrUnexpectedEOF)
}

// An install that took effect but ended with an error isn't ordered again,
// also where the served chain can't be checked: the device serves the
// certificate ordered last, so that install worked.
func TestRunInstallThatTookEffectIsntOrderedAgain(t *testing.T) {
	for name, roots := range map[string]bool{"device leaves out the intermediate": true, "no trust list": false} {
		t.Run(name, func(t *testing.T) {
			dev := &appliesThenFails{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}}
			h := newHarness(t, func() []byte { return dev.served })
			h.acme.ca = newTestCANamed(t, "Production-like CA")
			if roots {
				trustRoots = x509.NewCertPool()
			} else {
				trustRoots = nil
			}
			for i := 0; i < 14; i++ { // a week, twice a day
				h.now = t0.Add(time.Duration(i) * 12 * time.Hour)
				res, err := Run(context.Background(), dev, h.opts())
				if i == 0 {
					if err == nil {
						t.Fatal("the first run's install error was lost")
					}
					continue
				}
				if err != nil || res.Renewed {
					t.Fatalf("run %d: renewed=%v, %v", i, res.Renewed, err)
				}
			}
			if len(h.acme.orders) != 1 {
				t.Fatalf("orders in a week = %d, want 1", len(h.acme.orders))
			}
			if dev.installs != 1 {
				t.Fatalf("installs = %d, want 1", dev.installs)
			}
		})
	}
}

// The device serves the new certificate, but said for sure that a step of
// the install failed: saving its configuration, adding the chain, or
// binding the certificate. That install doesn't count as done, so the next
// try installs again instead of recording it.
func TestRunDefiniteInstallFailureIsNotCountedAsDone(t *testing.T) {
	for name, fail := range map[string]error{
		"save":  errors.New("fake: the configuration could not be saved"),
		"chain": &httpx.StatusError{Code: 400, Body: "fake: the intermediate was refused"},
		"bind":  errors.New("fake: binding the certificate to the web server failed"),
	} {
		t.Run(name, func(t *testing.T) {
			dev := &appliesThenFails{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}, err: fail}
			h := newHarness(t, func() []byte { return dev.served })
			h.acme.ca = newTestCANamed(t, "Production-like CA")
			trustRoots = nil
			if _, err := Run(context.Background(), dev, h.opts()); err == nil {
				t.Fatal("the install error was lost")
			}
			h.now = t0.Add(25 * time.Hour) // past the first waits
			if _, err := Run(context.Background(), dev, h.opts()); err == nil {
				t.Fatal("a definite install failure was taken as done")
			}
			if dev.installs != 2 {
				t.Fatalf("installs = %d, want the install tried again", dev.installs)
			}
		})
	}
}

// A definite install failure stays with its certificate also when the device
// serves it with a trusted chain: later runs report it instead of saying
// "not due", and the failure isn't cleared.
func TestRunDefiniteFailureWithTrustedChainIsReported(t *testing.T) {
	dev := &appliesThenFails{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}, err: errors.New("fake: the configuration could not be saved")}
	h := newHarness(t, func() []byte { return dev.served }) // the harness trusts its CA
	if _, err := Run(context.Background(), dev, h.opts()); err == nil {
		t.Fatal("the install error was lost")
	}
	for i := 1; i <= 3; i++ {
		h.now = t0.Add(time.Duration(i) * 25 * time.Hour)
		res, err := Run(context.Background(), dev, h.opts())
		if !errors.Is(err, ErrInstallIncomplete) || res.Renewed {
			t.Fatalf("run %d: renewed=%v, %v", i, res.Renewed, err)
		}
	}
	if len(h.acme.orders) != 1 || dev.installs != 1 {
		t.Fatalf("orders %d, installs %d, want 1 and 1", len(h.acme.orders), dev.installs)
	}
	if f := newState(h.opts().StateDir, dev, h.opts().Domains, h.opts().CADirURL).loadFailures(); f == nil || !f.InstallFailed {
		t.Fatalf("the failure record was cleared: %+v", f)
	}
}

// When the served certificate counts as installed but the record can't be
// written, the run says so, and still doesn't order again.
func TestRunReportsAFailedInstalledRecord(t *testing.T) {
	dev := &appliesThenFails{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}}
	h := newHarness(t, func() []byte { return dev.served })
	trustRoots = nil // the chain can't be checked: only the issued record makes it ours
	if _, err := Run(context.Background(), dev, h.opts()); err == nil {
		t.Fatal("the install error was lost")
	}
	st := newState(h.opts().StateDir, dev, h.opts().Domains, h.opts().CADirURL)
	check := verify
	verify = func(ctx context.Context, addr, serverName string, data []byte) error {
		if err := check(ctx, addr, serverName, data); err != nil {
			return err
		}
		// Simulate a storage failure after discovery, not an invalid
		// pre-existing record (which must now fail before discovery).
		return os.MkdirAll(filepath.Join(st.path("certs", ".pem"), "x"), 0o700)
	}
	h.now = t0.Add(25 * time.Hour)
	res, err := Run(context.Background(), dev, h.opts())
	if err == nil || !strings.Contains(err.Error(), "recording it as installed") || res.Renewed {
		t.Fatalf("renewed=%v, %v", res.Renewed, err)
	}
	if len(h.acme.orders) != 1 {
		t.Fatalf("orders %d, want 1", len(h.acme.orders))
	}
}

// Old staging state under the default CA's names holds up no production
// order: not when the device can't be seen (the installed record would
// count), and not when the device serves another certificate (the issued
// record would get the grace for an install that needs a hand).
func TestRunOldStagingStateDoesNotHoldUpProduction(t *testing.T) {
	for _, tc := range []string{"device not seen", "device serves another"} {
		t.Run(tc, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
			var override []byte
			gone := false
			h := newHarness(t, func() []byte {
				if gone {
					return nil
				}
				if override != nil {
					return override
				}
				return dev.served
			})
			trusted := h.acme.ca
			h.acme.ca = newTestCANamed(t, "(STAGING) Test Root")
			if res, err := Run(context.Background(), dev, h.opts()); err != nil || !res.Renewed {
				t.Fatalf("old staging run: %+v %v", res, err)
			}
			h.acme.ca = trusted
			h.now = t0.Add(time.Hour)
			if tc == "device not seen" {
				gone = true
			} else {
				leaf, _ := testcert.SelfSigned("pve01.example.com")
				override = leaf
			}
			res, err := Run(context.Background(), dev, h.opts())
			if len(h.acme.orders) != 2 || errors.Is(err, ErrNotServed) {
				t.Fatalf("production run: %d orders, %+v %v", len(h.acme.orders), res, err)
			}
		})
	}
}
