package legoflow

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"

	"github.com/dalali/certpush"
)

// testCA issues certificates a test trust pool accepts, standing in for a
// public CA.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	return newTestCANamed(t, "Test Root")
}

func newTestCANamed(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             t0.Add(-365 * 24 * time.Hour),
		NotAfter:              t0.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: key, pool: pool}
}

func (ca *testCA) issueFor(t *testing.T, pub any, notBefore time.Time, lifetime time.Duration, names ...string) (*x509.Certificate, []byte) {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (ca *testCA) issue(t *testing.T, notBefore time.Time, lifetime time.Duration, names ...string) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ca.issueFor(t, &key.PublicKey, notBefore, lifetime, names...)
}

// fakeACME stands in for lego's client.
type fakeACME struct {
	t           *testing.T
	ca          *testCA
	ari         renewalInfoFunc
	errs        []error // returned by successive orders, then nil
	orders      []string
	beforeOrder func()
	replaces    []string
}

func (f *fakeACME) RenewalInfo(c *x509.Certificate) (*certificate.RenewalInfoResponse, error) {
	if f.ari == nil {
		return nil, errors.New("no ARI")
	}
	return f.ari(c)
}

func (f *fakeACME) nextErr() error {
	if len(f.errs) == 0 {
		return nil
	}
	err := f.errs[0]
	f.errs = f.errs[1:]
	return err
}

func (f *fakeACME) Obtain(r certificate.ObtainRequest) (*certificate.Resource, error) {
	if f.beforeOrder != nil {
		f.beforeOrder()
	}
	f.orders = append(f.orders, "upload")
	f.replaces = append(f.replaces, r.ReplacesCertID)
	if err := f.nextErr(); err != nil {
		return nil, err
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, p := f.ca.issueFor(f.t, &key.PublicKey, timeNow().Add(-time.Minute), 90*24*time.Hour, r.Domains...)
	return &certificate.Resource{Certificate: p, PrivateKey: certcrypto.PEMEncode(key)}, nil
}

func (f *fakeACME) ObtainForCSR(r certificate.ObtainForCSRRequest) (*certificate.Resource, error) {
	f.orders = append(f.orders, "csr")
	f.replaces = append(f.replaces, r.ReplacesCertID)
	if err := f.nextErr(); err != nil {
		return nil, err
	}
	// Like Let's Encrypt, take the names from the common name and the
	// subjectAltName extension (RFC 8555 section 7.4).
	_, p := f.ca.issueFor(f.t, r.CSR.PublicKey, timeNow().Add(-time.Minute), 90*24*time.Hour, csrNames(r.CSR)...)
	return &certificate.Resource{Certificate: p}, nil
}

type fakeDev struct {
	name, addr string
}

func (d fakeDev) Name() string    { return d.name }
func (d fakeDev) Address() string { return d.addr }

// fakeUploader serves whatever was last installed, unless ignore is set
// (a device that needs a hand before it serves a new certificate).
type fakeUploader struct {
	fakeDev
	served     []byte
	installs   int
	installErr error
	ignore     bool
}

func (d *fakeUploader) Install(_ context.Context, c certpush.Certificate) error {
	d.installs++
	if d.installErr != nil {
		return d.installErr
	}
	if len(c.KeyPEM) == 0 {
		return errors.New("no key")
	}
	if !d.ignore {
		d.served = c.CertPEM
	}
	return nil
}

type fakeCSRDev struct {
	fakeDev
	key     *ecdsa.PrivateKey
	served  []byte
	csrs    int
	imports int
	// cnOnly leaves the subjectAltName extension out of the CSR, like
	// OpenBMC, which writes alternative names into the subject.
	cnOnly bool
}

func (d *fakeCSRDev) GenerateCSR(_ context.Context, req certpush.CSRRequest) ([]byte, error) {
	d.csrs++
	d.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: req.CommonName},
		DNSNames: req.AlternativeNames,
	}
	if d.cnOnly {
		tmpl.DNSNames = nil
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, d.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func (d *fakeCSRDev) ImportSigned(_ context.Context, c certpush.Certificate) error {
	d.imports++
	d.served = c.CertPEM
	return nil
}

type harness struct {
	t    *testing.T
	ca   *testCA
	acme *fakeACME
	now  time.Time
	dir  string
}

// newHarness swaps the CA, the device connection and the clock for fakes.
// served returns the PEM the device presents right now.
func newHarness(t *testing.T, served func() []byte) *harness {
	t.Helper()
	ca := newTestCA(t)
	h := &harness{t: t, ca: ca, now: t0, dir: t.TempDir()}
	h.acme = &fakeACME{t: t, ca: ca}
	oldClient, oldServed, oldRoots, oldNow, oldVerify := newClient, servedChain, trustRoots, timeNow, verify
	t.Cleanup(func() {
		newClient, servedChain, trustRoots, timeNow, verify = oldClient, oldServed, oldRoots, oldNow, oldVerify
	})
	newClient = func(context.Context, Options, string) (acmeClient, error) { return h.acme, nil }
	trustRoots = ca.pool
	timeNow = func() time.Time { return h.now }
	servedChain = func(context.Context, string, string) ([]*x509.Certificate, error) {
		p := served()
		if p == nil {
			return nil, errors.New("connection refused")
		}
		c, err := certpush.LeafFromPEM(p)
		if err != nil {
			return nil, err
		}
		return []*x509.Certificate{c}, nil
	}
	verify = func(_ context.Context, _, _ string, want []byte) error {
		got := served()
		gl, _ := certpush.LeafFromPEM(got)
		wl, _ := certpush.LeafFromPEM(want)
		if gl == nil || wl == nil || !bytes.Equal(gl.Raw, wl.Raw) {
			return errors.New("device serves another certificate")
		}
		return nil
	}
	return h
}

func (h *harness) opts() Options {
	return Options{
		Email: "ops@example.com", Domains: []string{"pve01.example.com"}, DNSProvider: "manual",
		AcceptTOS: true, StateDir: h.dir, Verify: true,
	}
}

func TestRunFirstRunReplacesSelfSignedCertificate(t *testing.T) {
	// A fresh Proxmox node serves a 2-year certificate from its own CA
	// that names the node. It must not count as "not due".
	_, selfSigned := leaf(t, t0.Add(-24*time.Hour), 730*24*time.Hour, "pve01.example.com")
	dev := &fakeUploader{fakeDev: fakeDev{"proxmox", "pve01.example.com:8006"}, served: selfSigned}
	h := newHarness(t, func() []byte { return dev.served })

	res, err := Run(context.Background(), dev, h.opts())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Renewed || dev.installs != 1 || len(h.acme.orders) != 1 {
		t.Fatalf("want one order and one install, got %+v, %d installs, orders %v", res, dev.installs, h.acme.orders)
	}
	if !strings.Contains(res.Reason, "no trusted CA") {
		t.Fatalf("reason = %q", res.Reason)
	}

	// The next run, a day later, sees its own certificate and does nothing.
	h.now = h.now.Add(24 * time.Hour)
	res, err = Run(context.Background(), dev, h.opts())
	if err != nil || res.Renewed || len(h.acme.orders) != 1 || dev.installs != 1 {
		t.Fatalf("second run: want no change, got %+v err %v orders %v", res, err, h.acme.orders)
	}
}

func TestRunNotDueTouchesNothing(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	_, dev.served = h.ca.issue(t, t0.Add(-10*24*time.Hour), 90*24*time.Hour, "pve01.example.com")
	h.acme.ari = window(t0.Add(40*24*time.Hour), t0.Add(42*24*time.Hour))

	res, err := Run(context.Background(), dev, h.opts())
	if err != nil || res.Renewed || dev.installs != 0 || len(h.acme.orders) != 0 {
		t.Fatalf("want no order and no install, got %+v err %v", res, err)
	}
	if !strings.Contains(res.Reason, "not due") {
		t.Fatalf("reason = %q", res.Reason)
	}
}

func TestRunARIRenewalSendsReplaces(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	cur, p := h.ca.issue(t, t0.Add(-10*24*time.Hour), 90*24*time.Hour, "pve01.example.com")
	dev.served = p
	h.acme.ari = window(t0.Add(-time.Hour), t0.Add(-time.Minute))

	if _, err := Run(context.Background(), dev, h.opts()); err != nil {
		t.Fatal(err)
	}
	want, _ := certificate.MakeARICertID(cur)
	if len(h.acme.replaces) != 1 || h.acme.replaces[0] != want {
		t.Fatalf("replaces = %v, want [%s]", h.acme.replaces, want)
	}
}

func TestRunRetriesWithoutReplacesOnlyWhenRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		orders int
		ok     bool
	}{
		{"CA refuses the replaces field", &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "cannot replace a certificate from another account", HTTPStatus: 400}, 2, true},
		{"DNS challenge fails", errors.New("acme: error presenting token"), 1, false},
		{"rate limited", &acme.RateLimitedError{ProblemDetails: &acme.ProblemDetails{Type: acme.RateLimitedErr, HTTPStatus: 429}, RetryAfter: "3600"}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
			h := newHarness(t, func() []byte { return dev.served })
			_, dev.served = h.ca.issue(t, t0.Add(-10*24*time.Hour), 90*24*time.Hour, "pve01.example.com")
			h.acme.ari = window(t0.Add(-time.Hour), t0.Add(-time.Minute))
			h.acme.errs = []error{tc.err}

			_, err := Run(context.Background(), dev, h.opts())
			if (err == nil) != tc.ok || len(h.acme.orders) != tc.orders {
				t.Fatalf("err %v, orders %d; want ok=%v, %d orders", err, len(h.acme.orders), tc.ok, tc.orders)
			}
			if tc.ok && h.acme.replaces[1] != "" {
				t.Fatal("the retry must leave out the replaces field")
			}
		})
	}
}

func TestRunInstallFailureDoesNotOrderAgain(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}, installErr: errors.New("permission denied")}
	h := newHarness(t, func() []byte { return dev.served })

	_, err := Run(context.Background(), dev, h.opts())
	if err == nil || !strings.Contains(err.Error(), "issued, but installing it failed") {
		t.Fatalf("want an install error, got %v", err)
	}
	// Daily runs while the device keeps failing: no new certificate.
	for day := 1; day <= 6; day++ {
		h.now = t0.Add(time.Duration(day) * 24 * time.Hour)
		_, err = Run(context.Background(), dev, h.opts())
		if !errors.Is(err, ErrInstallIncomplete) {
			t.Fatalf("day %d: want ErrInstallIncomplete, got %v", day, err)
		}
	}
	if len(h.acme.orders) != 1 {
		t.Fatalf("want 1 order in a week, got %d", len(h.acme.orders))
	}
	// --force gets a new one, after the device is fixed.
	dev.installErr = nil
	o := h.opts()
	o.Force = true
	if res, err := Run(context.Background(), dev, o); err != nil || !res.Renewed {
		t.Fatalf("forced run: %+v %v", res, err)
	}
}

func TestRunDeviceThatIgnoresTheNewCertificate(t *testing.T) {
	// OPNsense on a first run, or a BIG-IP checked on the wrong port:
	// the install works, but the device goes on serving its old one.
	_, factory := leaf(t, t0.Add(-24*time.Hour), 3650*24*time.Hour, "OPNsense.localdomain")
	dev := &fakeUploader{fakeDev: fakeDev{"opnsense", "fw:443"}, served: factory, ignore: true}
	h := newHarness(t, func() []byte { return dev.served })

	res, err := Run(context.Background(), dev, h.opts())
	if !res.Renewed || err == nil || !strings.Contains(err.Error(), "doesn't serve it") {
		t.Fatalf("want installed but not served, got %+v %v", res, err)
	}
	h.now = t0.Add(24 * time.Hour)
	if _, err := Run(context.Background(), dev, h.opts()); !errors.Is(err, ErrNotServed) {
		t.Fatalf("next day: want ErrNotServed, got %v", err)
	}
	// After a week it tries once more: still within five a week.
	h.now = t0.Add(8 * 24 * time.Hour)
	_, _ = Run(context.Background(), dev, h.opts())
	if len(h.acme.orders) != 2 {
		t.Fatalf("want a second order after a week, got %d", len(h.acme.orders))
	}
}

func TestRunBacksOffAfterFailures(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served }) // unreachable until installed
	dnsErr := errors.New("acme: error presenting token: DNS API refused")
	h.acme.errs = []error{dnsErr, dnsErr, dnsErr, dnsErr, dnsErr}

	run := func() error { _, err := Run(context.Background(), dev, h.opts()); return err }
	if err := run(); err == nil || errors.Is(err, ErrBackoff) {
		t.Fatalf("first run: want the DNS error, got %v", err)
	}
	// The failure is recorded by its summary; the full text, which can hold
	// what a device or DNS provider sent, isn't kept on disk.
	if err := run(); !errors.Is(err, ErrBackoff) || strings.Contains(err.Error(), "DNS API refused") {
		t.Fatalf("immediate rerun: want ErrBackoff without the raw error text, got %v", err)
	}
	for i, wait := range []time.Duration{time.Minute, 10 * time.Minute, 100 * time.Minute, 24 * time.Hour} {
		h.now = h.now.Add(wait - time.Second)
		if err := run(); !errors.Is(err, ErrBackoff) {
			t.Fatalf("step %d: before the wait is over, want ErrBackoff, got %v", i, err)
		}
		h.now = h.now.Add(time.Second)
		if err := run(); err == nil || errors.Is(err, ErrBackoff) {
			t.Fatalf("step %d: after the wait, want a new attempt, got %v", i, err)
		}
	}
	if len(h.acme.orders) != 5 {
		t.Fatalf("want 5 attempts, got %d", len(h.acme.orders))
	}
	// Success clears the record.
	h.now = h.now.Add(24 * time.Hour)
	if err := run(); err != nil {
		t.Fatalf("want success, got %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(h.dir, "failures")); len(entries) != 0 {
		t.Fatal("failure record left after a success")
	}
}

func TestNextTryHonorsRetryAfter(t *testing.T) {
	rl := &acme.RateLimitedError{ProblemDetails: &acme.ProblemDetails{Type: acme.RateLimitedErr, HTTPStatus: http.StatusTooManyRequests}, RetryAfter: "7200"}
	if got := nextTry(t0, 1, rl); !got.Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("Retry-After 7200: next try %s", got)
	}
	plain := &acme.ProblemDetails{HTTPStatus: http.StatusTooManyRequests}
	if got := nextTry(t0, 1, plain); got.Before(t0.Add(time.Hour)) {
		t.Fatalf("429 without Retry-After: next try %s, want at least an hour", got)
	}
	if got := nextTry(t0, 9, errors.New("x")); !got.Equal(t0.Add(24 * time.Hour)) {
		t.Fatalf("many failures: want once a day, got %s", got)
	}
}

func TestRunCSRDevice(t *testing.T) {
	dev := &fakeCSRDev{fakeDev: fakeDev{"idrac", "bmc:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	o.Domains = []string{"bmc01.example.com", "bmc01-alt.example.com"}

	res, err := Run(context.Background(), dev, o)
	if err != nil || !res.Renewed {
		t.Fatalf("%+v %v", res, err)
	}
	if dev.csrs != 1 || dev.imports != 1 || len(h.acme.orders) != 1 || h.acme.orders[0] != "csr" {
		t.Fatalf("csrs %d imports %d orders %v", dev.csrs, dev.imports, h.acme.orders)
	}
	if len(res.Certificate.KeyPEM) != 0 {
		t.Fatal("a CSR device's key must not leave it")
	}
}

func TestRunCSRDeviceWithCommonNameOnly(t *testing.T) {
	// OpenBMC's CSR names the domain only in its common name. That is
	// enough for one name.
	dev := &fakeCSRDev{fakeDev: fakeDev{"redfish", "bmc:443"}, cnOnly: true}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	o.Domains = []string{"bmc01.example.com"}
	res, err := Run(context.Background(), dev, o)
	if err != nil || !res.Renewed {
		t.Fatalf("%+v %v", res, err)
	}
	if res, err = Run(context.Background(), dev, o); err != nil || res.Renewed {
		t.Fatalf("second run: want not due, got %+v %v", res, err)
	}

	// With a second name the CSR can't cover the request: refuse before
	// ordering, instead of getting a certificate without it and ordering
	// again on every run.
	dev = &fakeCSRDev{fakeDev: fakeDev{"redfish", "bmc2:443"}, cnOnly: true}
	h = newHarness(t, func() []byte { return dev.served })
	o = h.opts()
	o.Domains = []string{"bmc02.example.com", "bmc02-alt.example.com"}
	res, err = Run(context.Background(), dev, o)
	if err == nil || res.Renewed || !strings.Contains(err.Error(), "leaves out bmc02-alt.example.com") {
		t.Fatalf("want an error naming the missing name, got %+v %v", res, err)
	}
	if len(h.acme.orders) != 0 || dev.imports != 0 {
		t.Fatalf("ordered %v, imported %d; want nothing", h.acme.orders, dev.imports)
	}
}

func TestRunRejectsBadOptions(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return nil })
	for name, mod := range map[string]func(*Options){
		"no terms":     func(o *Options) { o.AcceptTOS = false },
		"no domains":   func(o *Options) { o.Domains = nil },
		"bad key type": func(o *Options) { o.KeyType = "RSA2048" },
	} {
		o := h.opts()
		mod(&o)
		if _, err := Run(context.Background(), dev, o); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if len(h.acme.orders) != 0 {
		t.Fatal("bad options must not reach the CA")
	}
}

func TestParseKeyType(t *testing.T) {
	for name, want := range map[string]certcrypto.KeyType{
		"rsa2048": certcrypto.RSA2048, "RSA3072": certcrypto.RSA3072, "rsa4096": certcrypto.RSA4096,
		"ec256": certcrypto.EC256, " ec384 ": certcrypto.EC384,
	} {
		got, err := ParseKeyType(name)
		if err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", name, got, err, want)
		}
		if _, err := certcrypto.GeneratePrivateKey(got); err != nil {
			t.Errorf("%q: lego can't use it: %v", name, err)
		}
	}
	if _, err := ParseKeyType("rsa1024"); err == nil {
		t.Error("rsa1024: want an error")
	}
}

func TestAccountKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := accountKey(dir, "../../etc/x"); err == nil {
		t.Fatal("want an error for an email that is a path")
	}
	k1, err := accountKey(dir, "ops@example.com")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := accountKey(dir, "ops@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !k1.(*ecdsa.PrivateKey).Equal(k2) {
		t.Fatal("the account key must be reused")
	}
	fi, err := os.Stat(filepath.Join(dir, "accounts", "ops@example.com.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("account key file mode: %v %v", fi.Mode(), err)
	}
	if err := os.WriteFile(filepath.Join(dir, "accounts", "bad@example.com.key"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := accountKey(dir, "bad@example.com"); err == nil {
		t.Fatal("a broken account key must be an error, not a new account")
	}
}

func TestRunNotServedGuardYieldsWhenServedCertIsExpiring(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	// The device serves a certificate with 4 days left; installs fail.
	_, dev.served = h.ca.issue(t, t0.Add(-86*24*time.Hour), 90*24*time.Hour, "pve01.example.com")
	dev.installErr = errors.New("disk full")
	if _, err := Run(context.Background(), dev, h.opts()); err == nil {
		t.Fatal("want the install error")
	}
	h.now = t0.Add(12 * time.Hour) // 3.5 days left: still guarded
	if _, err := Run(context.Background(), dev, h.opts()); !errors.Is(err, ErrInstallIncomplete) || len(h.acme.orders) != 1 || dev.installs != 1 {
		t.Fatalf("3.5 days left: want prior refusal without another order or install, got %v", err)
	}
	h.now = t0.Add(2*24*time.Hour + time.Hour) // under 3 days left: order again
	dev.installErr = nil
	if res, err := Run(context.Background(), dev, h.opts()); err != nil || !res.Renewed {
		t.Fatalf("expiring: want a new order, got %+v %v", res, err)
	}
	if len(h.acme.orders) != 2 {
		t.Fatalf("orders = %d, want 2", len(h.acme.orders))
	}
}

func TestRunNotDueClearsOldFailures(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	st := newState(h.dir, dev, h.opts().Domains, "")
	if err := st.recordFailure(t0.Add(-48*time.Hour), errors.New("old")); err != nil {
		t.Fatal(err)
	}
	_, dev.served = h.ca.issue(t, t0.Add(-10*24*time.Hour), 90*24*time.Hour, "pve01.example.com")
	if res, err := Run(context.Background(), dev, h.opts()); err != nil || res.Renewed {
		t.Fatalf("%+v %v", res, err)
	}
	if st.loadFailures() != nil {
		t.Fatal("a run with nothing due must clear old failures")
	}
}

// bmcUploader is an iDRAC or iLO that accepts the new certificate but serves
// it only after a reset.
type bmcUploader struct {
	fakeUploader
	pending  []byte
	resets   int
	resetErr error
	reboot   bool // the reset changes nothing (the BMC is still stuck)
}

func (d *bmcUploader) Install(ctx context.Context, c certpush.Certificate) error {
	d.ignore = true
	if err := d.fakeUploader.Install(ctx, c); err != nil {
		return err
	}
	d.pending = c.CertPEM
	return nil
}

func (d *bmcUploader) ResetForNewCertificate(context.Context) error {
	d.resets++
	if d.resetErr != nil {
		return d.resetErr
	}
	if !d.reboot {
		d.served = d.pending
	}
	return nil
}

func TestRunResetsDeviceThatKeepsServingOldCertificate(t *testing.T) {
	_, factory := leaf(t, t0.Add(-24*time.Hour), 3650*24*time.Hour, "idrac.example.com")
	dev := &bmcUploader{fakeUploader: fakeUploader{fakeDev: fakeDev{"redfish", "idrac:443"}, served: factory}}
	h := newHarness(t, func() []byte { return dev.served })

	res, err := Run(context.Background(), dev, h.opts())
	if err != nil || !res.Renewed || dev.resets != 1 {
		t.Fatalf("want one reset and success, got %+v %v, %d resets", res, err, dev.resets)
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "reset") {
		t.Fatalf("notes = %q", res.Notes)
	}
}

func TestRunResetThatDoesNotHelp(t *testing.T) {
	_, factory := leaf(t, t0.Add(-24*time.Hour), 3650*24*time.Hour, "idrac.example.com")
	dev := &bmcUploader{fakeUploader: fakeUploader{fakeDev: fakeDev{"redfish", "idrac:443"}, served: factory}, reboot: true}
	h := newHarness(t, func() []byte { return dev.served })
	old := staleResetWait
	staleResetWait = time.Millisecond
	t.Cleanup(func() { staleResetWait = old })

	res, err := Run(context.Background(), dev, h.opts())
	if err == nil || !strings.Contains(err.Error(), "still not served after a reset") || dev.resets != 1 || len(res.Notes) != 1 {
		t.Fatalf("got %+v %v, %d resets", res, err, dev.resets)
	}
}

func TestRunNoResetWhenNotSupportedOrDeviceDown(t *testing.T) {
	_, factory := leaf(t, t0.Add(-24*time.Hour), 3650*24*time.Hour, "idrac.example.com")

	// CERTPUSH_REDFISH_RESET=never: the device says it can't be reset.
	dev := &bmcUploader{fakeUploader: fakeUploader{fakeDev: fakeDev{"redfish", "idrac:443"}, served: factory}, resetErr: certpush.ErrNotSupported}
	h := newHarness(t, func() []byte { return dev.served })
	res, err := Run(context.Background(), dev, h.opts())
	if err == nil || strings.Contains(err.Error(), "reset") || len(res.Notes) != 0 || dev.resets != 1 {
		t.Fatalf("not supported: got %+v %v", res, err)
	}

	// A device that doesn't answer may be restarting: leave it alone.
	down := &bmcUploader{fakeUploader: fakeUploader{fakeDev: fakeDev{"redfish", "idrac:443"}, served: factory}}
	h2 := newHarness(t, func() []byte {
		if down.installs > 0 {
			return nil
		}
		return down.served
	})
	h2.dir = t.TempDir()
	if _, err := Run(context.Background(), down, h2.opts()); err == nil || down.resets != 0 {
		t.Fatalf("device down: want an error and no reset, got %v, %d resets", err, down.resets)
	}

	// A reset that fails is reported.
	bad := &bmcUploader{fakeUploader: fakeUploader{fakeDev: fakeDev{"redfish", "idrac:443"}, served: factory}, resetErr: errors.New("401")}
	h3 := newHarness(t, func() []byte { return bad.served })
	h3.dir = t.TempDir()
	if _, err := Run(context.Background(), bad, h3.opts()); err == nil || !strings.Contains(err.Error(), "resetting the device to load it failed") {
		t.Fatalf("failed reset: got %v", err)
	}
}

// A DNS propagation wait outside 0 to 30 minutes is refused before anything
// talks to the CA; one inside the range is accepted.
func TestCheckOptionsPropagationWait(t *testing.T) {
	base := Options{AcceptTOS: true, Email: "ci@example.test", Domains: []string{"a.example.test"}, DNSProvider: "exec"}
	for _, tc := range []struct {
		wait time.Duration
		ok   bool
	}{{0, true}, {75 * time.Second, true}, {30 * time.Minute, true}, {-time.Second, false}, {31 * time.Minute, false}} {
		o := base
		o.DNSPropagationWait = tc.wait
		err := checkOptions(&o)
		if (err == nil) != tc.ok {
			t.Errorf("wait %s: %v", tc.wait, err)
		}
		if err != nil && !strings.Contains(err.Error(), "propagation wait") {
			t.Errorf("wait %s: unclear error %v", tc.wait, err)
		}
	}
}
