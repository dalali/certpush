package devtest

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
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
	"golang.org/x/crypto/ssh"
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
	// RootServed is set for a device that needs the CA's root too, and
	// serves it after the chain.
	RootServed bool
	// Mocked is set for a mocked device, whose errors can be shown.
	Mocked bool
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

	// Look is the time between two looks at the served certificate, for a
	// device that connections in quick succession disturb. Default a fifth
	// of Quiet.
	Look time.Duration

	// own makes the ordinary certificates in place of the test CA.
	own func(rsa bool) (certpush.Certificate, error)

	// probe supplies synthetic reads in rehearsals; normally steady uses ServedChain.
	probe func(context.Context, string, string) ([]*x509.Certificate, error)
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
	t.Run("cancelled runs", func(t *testing.T) { r.cancelledRuns(t) })
}

// cancelledRuns renews once for each CancelAfter time, with a context that
// ends then. Cut off at any point, the device must serve the old
// certificate or the new one, never nothing. Only a run that was still in
// the provider's hands when its deadline passed, and that the provider ended
// with the context's own error or with a dropped connection (how a device
// reached over SSH reports it: sshx closes the connection when the context
// ends), counts as cut off. A run that was done
// sooner, one that went on to succeed after its deadline, and one that
// failed for another reason are reported as such. When no run was cut off
// at all, the step fails, since cancelling was then never seen to work.
func (r Real) cancelledRuns(t *testing.T) {
	cut := 0
	for _, after := range r.CancelAfter {
		before := r.now(t)
		c, late, err := r.cutOff(r.device(t), after)
		var how string
		switch {
		case !late:
			how = fmt.Sprintf("finished before its cancel after %s, so not cut off", after)
		case err == nil:
			how = fmt.Sprintf("its deadline after %s passed, but the provider went on and succeeded, so not counted as cut off", after)
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
			how = fmt.Sprintf("cut off by its cancel after %s", after)
			cut++
		case cancelDropped(err):
			how = fmt.Sprintf("cut off by its cancel after %s, which dropped the connection", after)
			cut++
		default:
			how = fmt.Sprintf("its deadline after %s passed and it failed with an error that isn't the cancel, so not counted as cut off", after)
		}
		got := r.now(t)
		switch {
		case got.Equal(before):
			t.Logf("%s (error: %t): the old certificate is served", how, err != nil)
		case is(got, c):
			t.Logf("%s (error: %t): the new certificate is served", how, err != nil)
		default:
			t.Errorf("%s: neither the old nor the new certificate is served", how)
		}
	}
	if cut == 0 && len(r.CancelAfter) > 0 {
		t.Error("no run was still working when its cancel came, so cancelling wasn't tried: give shorter CancelAfter times")
	}
	r.install(t, true)
}

// cancelDropped reports whether err says the connection was closed or
// reset, as a provider's call reports a cancel when the connection is
// closed under it: io.EOF, net.ErrClosed or ECONNRESET (see
// httpx.ConnectionDropped), or an SSH command cut off without its exit
// status. cancelledRuns asks only once the run's deadline has passed.
func cancelDropped(err error) bool {
	var missing *ssh.ExitMissingError
	return httpx.ConnectionDropped(err) || errors.As(err, &missing)
}

// cutOff renews with a context whose deadline is after from the first
// provider call, and reports whether that deadline had passed when the
// provider returned (late). That alone doesn't show the cancel cut the
// provider off: the caller also looks at the error. A key for a device that takes one is made before the
// clock starts, since making an RSA key can take longer than a deadline.
func (r Real) cutOff(d certpush.Device, after time.Duration) (c certpush.Certificate, late bool, err error) {
	if up, ok := d.(certpush.Uploader); ok {
		if _, isCSR := d.(certpush.CSRDevice); !isCSR {
			if c, err = r.issue(true); err != nil {
				return c, false, err
			}
			ctx, cancel := context.WithTimeout(context.Background(), after)
			defer cancel()
			err = up.Install(ctx, c)
			// Read before the deferred cancel, which ends the context anyway.
			return c, ctx.Err() != nil, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), after)
	defer cancel()
	c, err = r.renew(ctx, d, true, nil)
	return c, ctx.Err() != nil, err
}

// loginSetting are the names of settings that log in.
var loginSetting = regexp.MustCompile(`^CERTPUSH_[A-Z0-9_]+_(PASSWORD|API_KEY|API_TOKEN|TOKEN|TOKEN_SECRET|SECRET|API_SECRET|USERNAME|USER)$`)

// refusedText is how the providers' errors say that a login was refused.
var refusedText = regexp.MustCompile(`(?i)\bHTTP 40[13]\b|unable to authenticate|(login|API key) (was )?refused`)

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
	if r.Mocked && err != nil {
		return what + ": " + shown(err, secretSettings(os.Environ()))
	}
	var s *httpx.StatusError
	var n net.Error
	switch {
	case err == nil:
		return what
	case errors.Is(err, errAnother):
		return what + ": another certificate is served"
	case errors.As(err, &s):
		return fmt.Sprintf("%s: HTTP status %d", what, s.Code)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return what + ": out of time"
	case errors.Is(err, io.EOF):
		return what + ": the connection was closed"
	case errors.As(err, &n):
		return what + ": the connection failed"
	}
	// Go's own words for a handshake that fails on this side.
	for text, words := range map[string]string{
		"tls: invalid signature by the server certificate": "the key in use doesn't belong to the certificate served",
		"tls: failed to parse certificate":                 "a certificate that can't be read is served",
		"does not look like a TLS handshake":               "the answer isn't TLS",
		"presented no certificate":                         "no certificate is served",
	} {
		if strings.Contains(err.Error(), text) {
			return what + ": " + words
		}
	}
	return what + ": an error (its text is kept out of this output)"
}

func (r Real) pause() time.Duration {
	if r.Look > 0 {
		return r.Look
	}
	return max(r.Quiet/5, 5*time.Millisecond)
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
	dev, isCSR := d.(certpush.CSRDevice)
	if !isCSR {
		c, err := r.issue(rsa)
		if err != nil {
			return c, err
		}
		if change != nil {
			c = change(c)
		}
		return c, d.(certpush.Uploader).Install(ctx, c)
	}
	c := certpush.Certificate{ChainPEM: testcert.CSRCA()}
	host, _, err := net.SplitHostPort(d.Address())
	if err != nil {
		return c, err
	}
	// Some devices insist on their own address in the request.
	csr, err := dev.GenerateCSR(ctx, certpush.CSRRequest{CommonName: r.Domain, AlternativeNames: []string{r.Domain, host}})
	if err != nil {
		return c, err
	}
	if c.CertPEM, err = testcert.SignCSR(csr); err != nil {
		return c, err
	}
	if change != nil {
		c = change(c)
	}
	return c, dev.ImportSigned(ctx, c)
}

// issue makes a key and a certificate for it from the test CA, for a
// device that takes both.
func (r Real) issue(rsa bool) (certpush.Certificate, error) {
	if r.own != nil {
		return r.own(rsa)
	}
	key, csr := testcert.Request(rsa, r.Domain)
	leaf, err := testcert.SignCSR(csr)
	return certpush.Certificate{CertPEM: leaf, ChainPEM: testcert.CSRCA(), KeyPEM: key}, err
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
			return errAnother
		}
		return nil
	})
	if p := r.chainProblem(chain, c); p != "" {
		t.Error(p)
	}
	return len(chain)
}

// rootOf says whether the last of served is one of roots, and the one that
// signed the certificate before it.
func rootOf(served []*x509.Certificate, roots []byte) bool {
	if len(served) < 2 {
		return false
	}
	last, before := served[len(served)-1], served[len(served)-2]
	return bytes.Contains(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: last.Raw})) && before.CheckSignatureFrom(last) == nil
}

// chainProblem says what is wrong with the certificates served after c's
// leaf, or returns "" when they are c's chain, which is the test CA's.
// A LeafOnly device may serve the leaf alone, on purpose.
func (r Real) chainProblem(served []*x509.Certificate, c certpush.Certificate) string {
	got := served[1:]
	if len(got) == 0 {
		if r.LeafOnly {
			return ""
		}
		return "the certificate is served without its intermediate"
	}
	var want [][]byte
	for rest := c.ChainPEM; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			want = append(want, b.Bytes)
		}
	}
	if r.RootServed && len(got) == len(want)+1 && rootOf(served, testcert.Roots()) {
		got = got[:len(got)-1]
	}
	if len(got) != len(want) {
		return fmt.Sprintf("%d certificates are served after the leaf, want %d: the test CA's chain", len(got), len(want))
	}
	for i := range got {
		if !bytes.Equal(got[i].Raw, want[i]) {
			return fmt.Sprintf("certificate %d after the leaf isn't the test CA's: another intermediate is served", i+1)
		}
	}
	return ""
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

// errAnother is what serves saw. Its words are the script's own.
var errAnother = errors.New("another certificate is served")

var errLeafUnsteady = errors.New("an acceptable certificate was served, but no acceptable leaf stayed steady")

// steady waits until ok takes the served chain, and the same leaf is served
// for the whole quiet time.
func (r Real) steady(t *testing.T, ok func([]*x509.Certificate) error) []*x509.Certificate {
	t.Helper()
	if r.Mocked {
		running.Settle() // also changes that are still to come
	}
	addr := r.device(t).Address()
	probe := r.probe
	if probe == nil {
		probe = certpush.ServedChain
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.Wait)
	defer cancel()
	var last []*x509.Certificate
	var since time.Time
	var why error // what the last check saw that the deadline didn't cut short
	for {
		chain, err := probe(ctx, addr, r.Domain)
		if err == nil {
			err = ok(chain)
		}
		if ctx.Err() == nil || why == nil {
			why = err
			if err == nil {
				why = errLeafUnsteady
			}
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
			if why == errLeafUnsteady {
				t.Fatalf("%s for %s within %s", why, r.Quiet, r.Wait)
			}
			t.Fatal(r.kind(fmt.Sprintf("the expected certificate wasn't served within %s", r.Wait), why))
		}
		time.Sleep(r.pause())
	}
}
