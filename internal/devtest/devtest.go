// Package devtest runs a provider's test script against its fake device: the
// steps a trial of the real product has to repeat.
package devtest

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// Domain is the name in the script's certificates.
const Domain = "device.example.com"

// Script describes a provider to the test script.
type Script struct {
	// Name is the provider and fake name.
	Name    string
	Options fakedev.Options
	// Build makes the device from the CERTPUSH_* variables, as
	// ConfigFromEnv does; it can shorten waits.
	Build func(t *testing.T) certpush.Device
	// Chain is how many certificates the device serves with an install.
	// Default 2, the leaf and its intermediate.
	Chain int
	// RSAOnly is set for devices that take no ECDSA keys.
	RSAOnly bool
	// Failures are the ways a run can fail.
	Failures []Failure
	// Secrets must never show in an error or in the fake's log. The
	// certificates' private keys are always checked.
	Secrets []string
}

// Failure is one failing run.
type Failure struct {
	Name string
	// Fault is a fake fault to turn on.
	Fault string
	// Env overrides settings for the failing run.
	Env map[string]string
	// Cert changes what is installed.
	Cert func(certpush.Certificate) certpush.Certificate
	// Want is text the error must have.
	Want string
	// ServesNew is set when the failure comes after the device has taken
	// the new certificate; otherwise the old one must still be served.
	ServesNew bool
	// RollsBack is set when the run switches to the new certificate and
	// back again, so that the old one can take a moment to return.
	RollsBack bool
}

// OtherKey swaps in the key of another certificate.
func OtherKey(c certpush.Certificate) certpush.Certificate {
	_, _, c.KeyPEM = testcert.Issued(true, Domain)
	return c
}

// Issue makes a certificate the way an ACME CA hands it out. It is good for
// localhost too, where fakes run whose providers verify them.
func Issue(rsa bool) certpush.Certificate {
	key, csr := testcert.Request(rsa, Domain, "localhost")
	leaf, err := testcert.SignCSR(csr)
	if err != nil {
		panic(err)
	}
	return certpush.Certificate{CertPEM: leaf, ChainPEM: testcert.CSRCA(), KeyPEM: key}
}

// running is the fake that Start started last. The scripts set environment
// variables, so they never run in parallel.
var running *fakedev.Fake

// Start runs the fake and sets the CERTPUSH_* variables for it.
func Start(t *testing.T, name string, o fakedev.Options) *fakedev.Fake {
	t.Helper()
	o.Trust = append(o.Trust, testcert.CSRCA()...)
	if o.RestartTime == 0 {
		o.RestartTime = 20 * time.Millisecond
	}
	e, err := fakedev.Start(name, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	running = e
	for _, kv := range e.Env() {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
	return e
}

// Install installs c on an upload device.
func Install(d certpush.Device, c certpush.Certificate) error {
	return d.(certpush.Uploader).Install(context.Background(), c)
}

// InstallCSR has a device make a signing request, signs it and imports the
// certificate, changed by change when that is set. The certificate it
// returns is the one it tried to import.
func InstallCSR(d certpush.Device, change func(certpush.Certificate) certpush.Certificate) (certpush.Certificate, error) {
	dev := d.(certpush.CSRDevice)
	host, _, _ := net.SplitHostPort(d.Address())
	csr, err := dev.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: Domain, AlternativeNames: []string{Domain, host}})
	if err != nil {
		return certpush.Certificate{}, err
	}
	leaf, err := testcert.SignCSR(csr)
	if err != nil {
		return certpush.Certificate{}, err
	}
	c := certpush.Certificate{CertPEM: leaf, ChainPEM: testcert.CSRCA()}
	if change != nil {
		c = change(c)
	}
	return c, dev.ImportSigned(context.Background(), c)
}

// AnotherRequest swaps in a certificate signed for another key.
func AnotherRequest(c certpush.Certificate) certpush.Certificate {
	c.CertPEM, c.ChainPEM, _ = testcert.Issued(true, Domain, "localhost")
	return c
}

// renew gives d a new certificate the way its kind of device takes one.
func renew(d certpush.Device, rsa bool, change func(certpush.Certificate) certpush.Certificate) (certpush.Certificate, error) {
	if _, ok := d.(certpush.CSRDevice); ok {
		return InstallCSR(d, change)
	}
	c := Issue(rsa)
	if change != nil {
		c = change(c)
	}
	return c, Install(d, c)
}

// Serves waits until d serves c's leaf, and until its web server is done
// restarting, and returns the chain's length.
func Serves(t *testing.T, d certpush.Device, c certpush.Certificate) int {
	t.Helper()
	leaf, err := certpush.LeafFromPEM(c.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		chain, err := certpush.ServedChain(ctx, d.Address(), Domain)
		if err == nil && bytes.Equal(chain[0].Raw, leaf.Raw) {
			running.Settle()
			return len(chain)
		}
		if ctx.Err() != nil {
			t.Fatalf("the device never served the certificate (last: %v)", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Verify stands in for certpush.Verify in providers that call it: that one
// watches the device for ten seconds more, and the script looks at what is
// served itself.
func Verify(ctx context.Context, addr, serverName string, certPEM []byte) error {
	leaf, err := certpush.LeafFromPEM(certPEM)
	if err != nil {
		return err
	}
	for range 40 {
		if c, err := certpush.Served(ctx, addr, serverName); err == nil && c.Equal(leaf) {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return errors.New("devtest: the new certificate isn't served")
}

// Now returns the leaf d serves once its web server is done restarting.
func Now(t *testing.T, d certpush.Device) *x509.Certificate {
	t.Helper()
	running.Settle()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		c, err := certpush.Served(ctx, d.Address(), Domain)
		if err == nil {
			return c
		}
		if ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func is(c *x509.Certificate, want certpush.Certificate) bool {
	return bytes.Equal(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), want.CertPEM)
}

// Run runs the whole script.
func (s Script) Run(t *testing.T) {
	if s.Chain == 0 {
		s.Chain = 2
	}
	t.Run("install and renew", func(t *testing.T) {
		Start(t, s.Name, s.Options)
		d := s.Build(t)
		factory := Now(t, d)
		// A first install, then two renewals that change the key type.
		for i, rsa := range []bool{true, s.RSAOnly, true} {
			c, err := renew(d, rsa, nil)
			if err != nil {
				t.Fatalf("install %d: %v", i+1, err)
			}
			if n := Serves(t, d, c); n != s.Chain {
				t.Fatalf("install %d: %d certificates served, want %d", i+1, n, s.Chain)
			}
			if _, ok := d.(certpush.CSRDevice); ok {
				continue // each request makes a new key
			}
			// The same certificate again is no error and changes nothing.
			if err := Install(d, c); err != nil {
				t.Fatalf("install %d repeated: %v", i+1, err)
			}
			Serves(t, d, c)
		}
		if Now(t, d).Equal(factory) {
			t.Fatal("still the factory certificate")
		}
	})
	for _, f := range s.Failures {
		t.Run(f.Name, func(t *testing.T) { s.fail(t, f) })
	}
}

// fail checks that a failed run says what went wrong, leaves the device
// serving the right certificate, tells no secrets, and that the next run
// works.
func (s Script) fail(t *testing.T, f Failure) {
	var log bytes.Buffer
	o := s.Options
	o.Log = &log
	e := Start(t, s.Name, o)
	good := s.Build(t)
	first, err := renew(good, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	Serves(t, good, first)

	if f.Fault != "" {
		if err := e.SetFaults(f.Fault); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range f.Env {
		t.Setenv(k, v)
	}
	next, err := renew(s.Build(t), true, f.Cert)
	if err == nil || !strings.Contains(err.Error(), f.Want) {
		t.Fatalf("want an error with %q, got %v", f.Want, err)
	}
	if f.ServesNew {
		Serves(t, good, next)
	} else if f.RollsBack {
		Serves(t, good, first)
	} else if !is(Now(t, good), first) {
		t.Fatal("a failed run changed the served certificate")
	}

	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	after, afterErr := renew(good, true, nil)
	if afterErr != nil {
		t.Fatalf("the run after the failure: %v", afterErr)
	}
	Serves(t, good, after)
	e.Close() // before reading the log it writes

	secrets := append([]string{"PRIVATE KEY-----"}, s.Secrets...)
	for k, v := range f.Env {
		if !strings.HasSuffix(k, "KEY") && !strings.HasSuffix(k, "PASSWORD") {
			continue
		}
		secrets = append(secrets, v)
	}
	for _, secret := range secrets {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error tells %q: %v", secret, err)
		}
		if strings.Contains(log.String(), secret) {
			t.Errorf("the fake's log tells %q:\n%s", secret, log.String())
		}
	}
}
