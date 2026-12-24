package devtest

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// Real is the test script for a device that can't be told to fail: a real
// one, or a fake that stands in for it in a rehearsal. It only makes
// changes that a user of certpush would make, and every step can run after
// any other has failed, so one bad step doesn't cost the rest of a trial.
type Real struct {
	// Build makes the device from the CERTPUSH_* variables, afresh each time.
	Build func() (certpush.Device, error)
	// Domain is the name in the certificates.
	Domain string
	// RSAOnly is set for devices that take no ECDSA keys, and LeafOnly for
	// those that serve no intermediates.
	RSAOnly, LeafOnly bool
	// BadLogin is the login setting to change, NAME=value, for a login that
	// the device must refuse. Empty skips that step.
	BadLogin string
	// Errors, when set, gets the full text of every error. The test's own
	// output never has it, only what kind of error it was: an error can
	// quote the device's answer.
	Errors io.Writer
	// Wait is how long the device may take to serve a new certificate, and
	// Quiet how long it must then keep serving it, so that a restart is
	// over before the next step. Defaults 10 minutes and 5 seconds.
	Wait, Quiet time.Duration
	// CancelAfter are the times after which a run is cancelled, one run
	// for each. Default 0.2, 0.5, 1, 2 and 4 seconds.
	CancelAfter []time.Duration
}

// Run runs the script.
func (r Real) Run(t *testing.T) {
	if r.Domain == "" {
		r.Domain = Domain
	}
	if r.Wait == 0 {
		r.Wait = 10 * time.Minute
	}
	if r.Quiet == 0 {
		r.Quiet = 5 * time.Second
	}
	if r.CancelAfter == nil {
		r.CancelAfter = []time.Duration{200 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}
	}
	if !t.Run("look", func(t *testing.T) {
		c := r.now(t)
		t.Logf("serves a certificate that ends %s", c.NotAfter.UTC().Format(time.DateOnly))
	}) {
		t.Fatal("the device can't be reached, so nothing was changed")
	}
	t.Run("first install", func(t *testing.T) { r.install(t, true) })
	t.Run("same certificate again", func(t *testing.T) {
		d := r.device(t)
		if _, ok := d.(certpush.CSRDevice); ok {
			t.Skip("each request makes a new key")
		}
		c := r.install(t, true)
		if err := Install(d, c); err != nil {
			t.Fatal(r.kind("installing it again", err))
		}
		r.serves(t, c)
	})
	t.Run("ECDSA key", func(t *testing.T) {
		if _, ok := r.device(t).(certpush.CSRDevice); ok || r.RSAOnly {
			t.Skip("this device takes no ECDSA key from certpush")
		}
		r.install(t, false)
	})
	t.Run("RSA key again", func(t *testing.T) { r.install(t, true) })
	t.Run("wrong login", func(t *testing.T) {
		if r.BadLogin == "" {
			t.Skip("no wrong login set")
		}
		k, v, ok := strings.Cut(r.BadLogin, "=")
		if !ok || !loginSetting.MatchString(k) || os.Getenv(k) == "" || v == "" || v == os.Getenv(k) {
			t.Fatal("the wrong login must be NAME=value, for a password, key, token or user setting that is in use, with another value")
		}
		before := r.now(t)
		var buildErr, err error
		t.Run("run", func(t *testing.T) { // the setting is back after it
			t.Setenv(k, v)
			var d certpush.Device
			if d, buildErr = r.Build(); buildErr == nil {
				_, err = r.renew(context.Background(), d, true, nil)
			}
		})
		switch {
		case buildErr != nil:
			t.Fatal(r.kind("certpush refused the setting itself, so the login wasn't tried", buildErr))
		case err == nil:
			t.Fatal("a wrong login was taken")
		case !loginRefused(err):
			t.Error(r.kind("the run failed, but not because the login was refused", err))
		}
		if strings.Contains(err.Error(), v) {
			t.Error("the error tells the login that was used")
		}
		r.still(t, before)
	})
	t.Run("another certificate's key", func(t *testing.T) {
		d, before, change := r.device(t), r.now(t), OtherKey
		if _, ok := d.(certpush.CSRDevice); ok {
			change = AnotherRequest
		}
		if _, err := r.renew(context.Background(), d, true, change); err == nil {
			t.Error("a key that doesn't belong to the certificate was taken")
		} else {
			t.Log(r.kind("refused", err))
		}
		r.still(t, before)
	})
	t.Run("cancelled runs", func(t *testing.T) {
		for _, after := range r.CancelAfter {
			before := r.now(t)
			ctx, cancel := context.WithTimeout(context.Background(), after)
			c, err := r.renew(ctx, r.device(t), true, nil)
			cancel()
			// Cut off at any point, the device must serve the old
			// certificate or the new one, never nothing.
			got := r.now(t)
			switch {
			case got.Equal(before):
				t.Logf("cancelled after %s (error: %t): the old certificate is served", after, err != nil)
			case is(got, c):
				t.Logf("cancelled after %s (error: %t): the new certificate is served", after, err != nil)
			default:
				t.Errorf("cancelled after %s: neither the old nor the new certificate is served", after)
			}
		}
		r.install(t, true)
	})
}

// loginSetting are the names of settings that log in.
var loginSetting = regexp.MustCompile(`^CERTPUSH_[A-Z0-9_]+_(PASSWORD|API_KEY|API_TOKEN|TOKEN|TOKEN_SECRET|SECRET|API_SECRET|USERNAME|USER)$`)

// refusedText is how the providers' errors say that a login was refused.
var refusedText = regexp.MustCompile(`(?i)\bHTTP 40[13]\b|unable to authenticate|login (was )?refused`)

// loginRefused tells a refused login from other errors.
func loginRefused(err error) bool {
	var s *httpx.StatusError
	if errors.As(err, &s) {
		return s.Code == http.StatusUnauthorized || s.Code == http.StatusForbidden
	}
	return refusedText.MatchString(err.Error())
}

// kind says what went wrong without quoting the error, which can hold the
// device's answer. The full text goes to r.Errors.
func (r Real) kind(what string, err error) string {
	if r.Errors != nil {
		fmt.Fprintf(r.Errors, "%s: %v\n", what, err)
	}
	var s *httpx.StatusError
	var n net.Error
	switch {
	case err == nil:
		return what
	case errors.As(err, &s):
		return fmt.Sprintf("%s: HTTP status %d", what, s.Code)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return what + ": out of time"
	case errors.As(err, &n):
		return what + ": the connection failed"
	default:
		return what + ": an error (its text is kept out of this output)"
	}
}

func (r Real) device(t *testing.T) certpush.Device {
	t.Helper()
	d, err := r.Build()
	if err != nil {
		t.Fatal(r.kind("setting up the device", err))
	}
	return d
}

// renew installs a new certificate, changed by change when that is set, and
// returns the one it tried.
func (r Real) renew(ctx context.Context, d certpush.Device, rsa bool, change func(certpush.Certificate) certpush.Certificate) (certpush.Certificate, error) {
	c := certpush.Certificate{ChainPEM: testcert.CSRCA()}
	var csr []byte
	dev, isCSR := d.(certpush.CSRDevice)
	if isCSR {
		host, _, err := net.SplitHostPort(d.Address())
		if err != nil {
			return c, err
		}
		// Some devices insist on their own address in the request.
		if csr, err = dev.GenerateCSR(ctx, certpush.CSRRequest{CommonName: r.Domain, AlternativeNames: []string{r.Domain, host}}); err != nil {
			return c, err
		}
	} else {
		c.KeyPEM, csr = testcert.Request(rsa, r.Domain)
	}
	leaf, err := testcert.SignCSR(csr)
	if err != nil {
		return c, err
	}
	c.CertPEM = leaf
	if change != nil {
		c = change(c)
	}
	if isCSR {
		return c, dev.ImportSigned(ctx, c)
	}
	return c, d.(certpush.Uploader).Install(ctx, c)
}

// install installs a new certificate and waits until it is served.
func (r Real) install(t *testing.T, rsa bool) certpush.Certificate {
	t.Helper()
	start := time.Now()
	c, err := r.renew(context.Background(), r.device(t), rsa, nil)
	if err != nil {
		t.Fatal(r.kind("installing a certificate", err))
	}
	ran := time.Since(start)
	n := r.serves(t, c)
	t.Logf("the run took %.1fs; %d certificates served after %.1fs", ran.Seconds(), n, time.Since(start).Seconds())
	return c
}

// serves waits until the device serves c, and returns the chain's length.
func (r Real) serves(t *testing.T, c certpush.Certificate) int {
	t.Helper()
	chain := r.steady(t, func(got []*x509.Certificate) error {
		if !is(got[0], c) {
			return fmt.Errorf("another certificate is served")
		}
		return nil
	})
	if len(chain) < 2 && !r.LeafOnly {
		t.Error("the certificate is served without its intermediate")
	}
	return len(chain)
}

// still checks that the device serves what it did before.
func (r Real) still(t *testing.T, before *x509.Certificate) {
	t.Helper()
	if !r.now(t).Equal(before) {
		t.Error("a failed run changed the served certificate")
	}
}

// now returns the certificate the device serves.
func (r Real) now(t *testing.T) *x509.Certificate {
	t.Helper()
	return r.steady(t, func([]*x509.Certificate) error { return nil })[0]
}

// steady waits until ok takes the served chain, and the same leaf is served
// for the whole quiet time.
func (r Real) steady(t *testing.T, ok func([]*x509.Certificate) error) []*x509.Certificate {
	t.Helper()
	addr := r.device(t).Address()
	ctx, cancel := context.WithTimeout(context.Background(), r.Wait)
	defer cancel()
	var last []*x509.Certificate
	var since time.Time
	for {
		chain, err := certpush.ServedChain(ctx, addr, r.Domain)
		if err == nil {
			err = ok(chain)
		}
		switch {
		case err != nil:
			last = nil
		case last == nil || !bytes.Equal(last[0].Raw, chain[0].Raw):
			last, since = chain, time.Now()
		case time.Since(since) >= r.Quiet:
			return chain
		}
		if ctx.Err() != nil {
			t.Fatal(r.kind(fmt.Sprintf("the expected certificate wasn't served within %s", r.Wait), err))
		}
		time.Sleep(max(r.Quiet/5, 5*time.Millisecond))
	}
}
