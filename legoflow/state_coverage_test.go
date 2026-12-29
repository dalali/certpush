package legoflow

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certificate"
)

func TestRunRenewalDecisionAndPersistedState(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name, reason string
		age          time.Duration
		ari          string
		force, renew bool
	}{
		{name: "future ARI postpones the age fallback", reason: "not due", age: 61 * day, ari: "future"},
		{name: "ARI asks for early renewal", reason: "renewal info says to renew", age: 10 * day, ari: "open", renew: true},
		{name: "days-left boundary without ARI", reason: "due: expires", age: 60 * day, renew: true},
		{name: "force skips both backoff and ARI", reason: "forced", age: 10 * day, ari: "future", force: true, renew: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}}
			h := newHarness(t, func() []byte { return dev.served })
			o := h.opts()
			o.Force = tc.force
			old, previous := h.ca.issue(t, h.now.Add(-tc.age), 90*day, o.Domains...)
			dev.served = previous
			st := newState(o.StateDir, dev, o.Domains, "")
			if err := st.saveInstalled(previous); err != nil {
				t.Fatal(err)
			}
			if err := st.saveIssued(previous); err != nil {
				t.Fatal(err)
			}
			if tc.force {
				if err := st.recordFailure(h.now, errors.New("fixture failure")); err != nil {
					t.Fatal(err)
				}
			}
			ariCalls := 0
			h.acme.ari = func(c *x509.Certificate) (*certificate.RenewalInfoResponse, error) {
				ariCalls++
				if !bytes.Equal(c.Raw, old.Raw) {
					t.Error("ARI must use the certificate in service")
				}
				switch tc.ari {
				case "future":
					return window(h.now.Add(day), h.now.Add(2*day))(c)
				case "open":
					return window(h.now.Add(-time.Hour), h.now.Add(-time.Minute))(c)
				default:
					return nil, errors.New("fixture CA has no renewal info")
				}
			}
			res, err := Run(context.Background(), dev, o)
			if err != nil || res.Renewed != tc.renew || !strings.Contains(res.Reason, tc.reason) {
				t.Fatalf("renewal=%v, reason %q, error %v", res.Renewed, res.Reason, err)
			}
			wantARICalls := 1
			if tc.force {
				wantARICalls = 0
			}
			if ariCalls != wantARICalls {
				t.Errorf("ARI calls=%d, want %d", ariCalls, wantARICalls)
			}
			wantOrders := 0
			if tc.renew {
				wantOrders = 1
			}
			if len(h.acme.orders) != wantOrders || dev.installs != wantOrders {
				t.Fatalf("orders=%d, installs=%d, want %d each", len(h.acme.orders), dev.installs, wantOrders)
			}
			if tc.renew {
				wantID := ""
				if tc.ari == "open" {
					wantID, err = certificate.MakeARICertID(old)
					if err != nil {
						t.Fatal(err)
					}
				}
				if h.acme.replaces[0] != wantID {
					t.Error("order had the wrong replaces value")
				}
			}
			actual := st.loadInstalled()
			issued := st.loadIssued()
			if actual == nil || issued == nil || !bytes.Equal(actual.Raw, issued.Raw) ||
				bytes.Equal(actual.Raw, old.Raw) == tc.renew || st.loadFailures() != nil {
				t.Error("known certificate state did not match the renewal outcome")
			}
		})
	}
}

func TestRunLostOrderResponseBacksOffWithoutChangingCertificateState(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	old, previous := h.ca.issue(t, h.now.Add(-65*24*time.Hour), 90*24*time.Hour, o.Domains...)
	dev.served = previous
	st := newState(o.StateDir, dev, o.Domains, "")
	if err := st.saveInstalled(previous); err != nil {
		t.Fatal(err)
	}
	if err := st.saveIssued(previous); err != nil {
		t.Fatal(err)
	}
	// The fake records the order call before dropping its answer. The
	// caller cannot know whether the CA issued a certificate.
	h.acme.errs = []error{io.ErrUnexpectedEOF}
	res, err := Run(context.Background(), dev, o)
	if !errors.Is(err, io.ErrUnexpectedEOF) || res.Renewed || dev.installs != 0 || len(h.acme.orders) != 1 {
		t.Fatal("an unanswered order must not be retried immediately or treated as an install")
	}
	if a, b := st.loadInstalled(), st.loadIssued(); a == nil || b == nil ||
		!bytes.Equal(a.Raw, old.Raw) || !bytes.Equal(b.Raw, old.Raw) {
		t.Fatal("an unanswered order changed the previous certificate records")
	}
	f := st.loadFailures()
	if f == nil || f.Count != 1 || !f.NextTry.After(h.now) {
		t.Fatal("an unanswered order did not record a retry delay")
	}
	if _, err = Run(context.Background(), dev, o); !errors.Is(err, ErrBackoff) || len(h.acme.orders) != 1 {
		t.Fatal("the next invocation ordered again before the retry delay")
	}
	h.now = f.NextTry
	if res, err = Run(context.Background(), dev, o); err != nil || !res.Renewed || len(h.acme.orders) != 2 || dev.installs != 1 || st.loadFailures() != nil {
		t.Fatal("retry did not recover after the recorded delay")
	}
}

func TestRunKeepsIssuedLeafWhenDeviceInstallFails(t *testing.T) {
	failure := errors.New("fixture install refused")
	dev := &fakeUploader{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}, installErr: failure}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	st := newState(o.StateDir, dev, o.Domains, "")
	_, dev.served = leaf(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	factory := bytes.Clone(dev.served)
	previous, oldPEM := h.ca.issue(t, h.now.Add(-24*time.Hour), 90*24*time.Hour, o.Domains...)
	if err := st.saveInstalled(oldPEM); err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), dev, o)
	if !errors.Is(err, failure) || res.Renewed || dev.installs != 1 || len(h.acme.orders) != 1 {
		t.Fatal("expected issuance followed by exactly one failed install")
	}
	got := st.loadIssued()
	file, err := os.ReadFile(st.path("issued", ".pem"))
	if err != nil || got == nil || bytes.Equal(got.Raw, previous.Raw) || bytes.Contains(file, []byte("PRIVATE KEY-----")) {
		t.Fatal("issued state must retain only the new public certificate")
	}
	if installed := st.loadInstalled(); installed == nil || !bytes.Equal(installed.Raw, previous.Raw) || !bytes.Equal(dev.served, factory) {
		t.Fatal("the failed install replaced the installed record or the served certificate")
	}
	h.now = h.now.Add(24 * time.Hour)
	if _, err = Run(context.Background(), dev, o); !errors.Is(err, ErrInstallIncomplete) || len(h.acme.orders) != 1 || dev.installs != 1 {
		t.Fatalf("the next run must report the prior refusal and avoid duplicate work: %v", err)
	}
}

func TestRunDistinguishesIssuedAndInstalledRecordWriteFailures(t *testing.T) {
	for _, tc := range []struct {
		blockedState, want string
		install            bool
	}{
		{blockedState: "issued", want: "couldn't record the new certificate"},
		{blockedState: "certs", want: "installed, but couldn't record it", install: true},
	} {
		t.Run(tc.blockedState, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}}
			h := newHarness(t, func() []byte { return dev.served })
			o := h.opts()
			st := newState(o.StateDir, dev, o.Domains, "")
			// Simulate the path becoming unusable after preflight: a
			// directory at the expected file path reliably blocks rename.
			h.acme.beforeOrder = func() {
				if err := os.MkdirAll(st.path(tc.blockedState, ".pem"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Run(context.Background(), dev, o)
			if err == nil || !strings.Contains(err.Error(), tc.want) || res.Renewed != tc.install || len(h.acme.orders) != 1 {
				t.Fatal("expected the failure to distinguish issuance from a completed install")
			}
			if tc.install {
				saved := st.loadIssued()
				if dev.installs != 1 || saved == nil || !bytes.Equal(res.Certificate.CertPEM, dev.served) ||
					len(saved.Raw) == 0 || st.loadInstalled() != nil {
					t.Fatal("the installed certificate must be returned and remain in issued state")
				}
			} else if dev.installs != 0 || st.loadIssued() != nil || st.loadInstalled() != nil {
				t.Fatal("the device was changed without a durable issuance record")
			}
		})
	}
}
