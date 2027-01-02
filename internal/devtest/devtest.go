// Package devtest runs a provider's test script against its fake device: the
// steps a trial of the real product has to repeat.
package devtest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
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
	// certificates' private keys and the passwords, keys and tokens in the
	// settings are always checked.
	Secrets []string
	// CancelAfter are the moments at which "cancelled runs" cancels a
	// renewal. Default DefaultCancelAfter; set it shorter for a fake whose
	// jobs take long, and to none with a single 0 to skip the step.
	CancelAfter []time.Duration
	// OutcomeIssue is the open issue of a provider that was seen to return
	// an error that reads as definite while the new certificate is served.
	// "cancelled runs" then only logs that, as long as the error isn't the
	// device's own refusal and the chain is right. The fix takes this out.
	OutcomeIssue int
	// SlowJob is the job time of the "slow device" step. Default 150ms; a
	// negative value skips the step.
	SlowJob time.Duration
}

// DefaultCancelAfter cancels a renewal at moments spread over a run, from
// before the first request to late in it. Which step a moment cuts depends
// on the provider and the machine.
var DefaultCancelAfter = []time.Duration{
	100 * time.Microsecond, 300 * time.Microsecond, time.Millisecond, 3 * time.Millisecond, 8 * time.Millisecond,
	20 * time.Millisecond, 50 * time.Millisecond, 120 * time.Millisecond,
	300 * time.Millisecond,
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
	return issued(testcert.Request(rsa, Domain, "localhost"))
}

// Shaped is a new certificate out of the ordinary. It is for Domain when s
// has no names.
func Shaped(s testcert.Shape) certpush.Certificate {
	if len(s.Names) == 0 {
		s.Names = []string{Domain}
	}
	leaf, chain, key := testcert.Make(s)
	return certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
}

func issued(key, csr []byte) certpush.Certificate {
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
	t.Cleanup(func() {
		e.Close()
		if err := e.Missed(); err != nil {
			t.Error("the mocked device can't play this: ", err)
		}
	})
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

// InstallCtx is Install with a context.
func InstallCtx(ctx context.Context, d certpush.Device, c certpush.Certificate) error {
	return d.(certpush.Uploader).Install(ctx, c)
}

// InstallCSR has a device make a signing request, signs it and imports the
// certificate, changed by change when that is set. The certificate it
// returns is the one it tried to import.
func InstallCSR(d certpush.Device, change func(certpush.Certificate) certpush.Certificate) (certpush.Certificate, error) {
	return installCSR(context.Background(), d, change)
}

func installCSR(ctx context.Context, d certpush.Device, change func(certpush.Certificate) certpush.Certificate) (certpush.Certificate, error) {
	dev := d.(certpush.CSRDevice)
	host, _, _ := net.SplitHostPort(d.Address())
	csr, err := dev.GenerateCSR(ctx, certpush.CSRRequest{CommonName: Domain, AlternativeNames: []string{Domain, host}})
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
	return c, dev.ImportSigned(ctx, c)
}

// AnotherRequest swaps in a certificate signed for another key.
func AnotherRequest(c certpush.Certificate) certpush.Certificate {
	c.CertPEM, c.ChainPEM, _ = testcert.Issued(true, Domain, "localhost")
	return c
}

// renew gives d a new certificate the way its kind of device takes one.
func renew(d certpush.Device, rsa bool, change func(certpush.Certificate) certpush.Certificate) (certpush.Certificate, error) {
	return renewCtx(context.Background(), d, func() certpush.Certificate { return Issue(rsa) }, change)
}

func renewCtx(ctx context.Context, d certpush.Device, issue func() certpush.Certificate, change func(certpush.Certificate) certpush.Certificate) (certpush.Certificate, error) {
	if _, ok := d.(certpush.CSRDevice); ok {
		return installCSR(ctx, d, change)
	}
	c := issue()
	if change != nil {
		c = change(c)
	}
	return c, InstallCtx(ctx, d, c)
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
	var why error // what the last check saw that the deadline didn't cut short
	for {
		chain, err := certpush.ServedChain(ctx, d.Address(), Domain)
		if err == nil && bytes.Equal(chain[0].Raw, leaf.Raw) {
			running.Settle()
			return len(chain)
		}
		if err == nil {
			err = errors.New("it serves another certificate")
		}
		if ctx.Err() == nil || why == nil {
			why = err
		}
		if ctx.Err() != nil {
			t.Fatalf("the device never served the certificate (last: %v)", why)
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
	return nowChain(t, d)[0]
}

// nowChain is Now with the rest of the chain.
func nowChain(t *testing.T, d certpush.Device) []*x509.Certificate {
	t.Helper()
	running.Settle()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		chain, err := certpush.ServedChain(ctx, d.Address(), Domain)
		if err == nil {
			return chain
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
		secrets := s.secrets(Start(t, s.Name, s.Options))
		d := s.Build(t)
		factory := Now(t, d)
		// A first install, then two renewals that change the key type.
		for i, rsa := range []bool{true, s.RSAOnly, true} {
			c, err := renew(d, rsa, nil)
			if err != nil {
				t.Fatalf("install %d: %s", i+1, shown(err, secrets, c.KeyPEM))
			}
			if n := Serves(t, d, c); n != s.Chain {
				t.Fatalf("install %d: %d certificates served, want %d", i+1, n, s.Chain)
			}
			if _, ok := d.(certpush.CSRDevice); ok {
				continue // each request makes a new key
			}
			// The same certificate again is no error and changes nothing.
			if err := Install(d, c); err != nil {
				t.Fatalf("install %d repeated: %s", i+1, shown(err, secrets, c.KeyPEM))
			}
			Serves(t, d, c)
		}
		if Now(t, d).Equal(factory) {
			t.Fatal("still the factory certificate")
		}
	})
	t.Run("slow device", func(t *testing.T) { s.slow(t) })
	t.Run("cancelled runs", func(t *testing.T) { s.cancelled(t) })
	for _, f := range s.Failures {
		t.Run(f.Name, func(t *testing.T) { s.fail(t, f) })
	}
}

// slow repeats install and renewal with a key-type change on a device whose
// jobs (imports, commits) take a while to finish.
func (s Script) slow(t *testing.T) {
	job := s.SlowJob
	if job < 0 {
		t.Skip("no slow step for this device")
	}
	if job == 0 {
		job = 150 * time.Millisecond
	}
	o := s.Options
	o.JobTime = job
	secrets := s.secrets(Start(t, s.Name, o))
	d := s.Build(t)
	for i, rsa := range []bool{true, s.RSAOnly, true} {
		c, err := renew(d, rsa, nil)
		if err != nil {
			t.Fatalf("install %d: %s", i+1, shown(err, secrets, c.KeyPEM))
		}
		Serves(t, d, c)
	}
}

// cancelled renews once for each CancelAfter moment, changing the key type
// each time, with a context that is cancelled then. A cancelled run may fail
// or finish, but the device must then serve the old certificate or the new
// one with its own chain, the error must tell no secrets, and the next run
// must work. Only when the outcome is unknown, or when the cancelled run's own
// error asked for the mocked device's Recover, may the next run refuse to go
// over what was left. It must then have changed nothing. When its error asks
// for Recover too, the script does that, and the run after it must work;
// otherwise the script goes on with a fresh device. At least one moment must
// do without either.
//
// It is a smoke test over a spread of moments: the moments are timed, so it
// can't say which step each one cuts. For an upload device the certificate is
// made before the clock starts, so that no moment is spent before the first
// request. A provider's own tests cancel at a named step where that matters.
func (s Script) cancelled(t *testing.T) {
	moments := s.CancelAfter
	if moments == nil {
		moments = DefaultCancelAfter
	}
	if len(moments) == 1 && moments[0] == 0 {
		t.Skip("no cancelled runs for this device")
	}
	secrets := s.secrets(Start(t, s.Name, s.Options))
	d := s.Build(t)
	served, err := renew(d, true, nil)
	if err != nil {
		t.Fatal(shown(err, secrets, served.KeyPEM))
	}
	Serves(t, d, served)
	was := nowChain(t, d)
	if err := s.left(nil, was, served); err != nil {
		t.Fatal("the first install: ", err)
	}
	rsa, refused := true, 0
	for _, after := range moments {
		rsa = !rsa && !s.RSAOnly || s.RSAOnly
		var c certpush.Certificate
		var err error
		if _, csr := d.(certpush.CSRDevice); csr {
			ctx, cancel := context.WithTimeout(context.Background(), after)
			c, err = installCSR(ctx, d, nil)
			cancel()
		} else {
			c = Issue(rsa)
			ctx, cancel := context.WithTimeout(context.Background(), after)
			err = InstallCtx(ctx, d, c)
			cancel()
		}
		t.Logf("cancelled after %s: finished %t", after, err == nil)
		if err == nil {
			Serves(t, d, c)
			served = c
		} else {
			report(t, "the error of the run cancelled after "+after.String(), err.Error(), secrets, [][]byte{served.KeyPEM, c.KeyPEM})
		}
		running.Settle() // what the cancelled run asked for can still be on its way
		now := nowChain(t, d)
		note, wrong := s.ended(was, now, c, err)
		if wrong != nil {
			t.Fatalf("cancelled after %s: %s", after, wrong)
		}
		if note != "" {
			t.Logf("cancelled after %s: %s", after, note)
		}
		was = now
		kept, _, counted := running.Inventory()
		next, nextErr := renew(d, rsa, nil)
		if nextErr != nil {
			// A run that was cut off before it touched the certificate says that
			// the old one is in use, and also what it left on the device.
			recovery := definite(nextErr) && running.AsksRecovery(nextErr) && (mayRefuse(err, nextErr) || running.AsksRecovery(err))
			if !recovery && !mayRefuse(err, nextErr) {
				t.Fatalf("the run after the one cancelled after %s: %s", after, shown(nextErr, secrets, next.KeyPEM))
			}
			report(t, "the error of the run that refused to go on", nextErr.Error(), secrets, [][]byte{served.KeyPEM, c.KeyPEM, next.KeyPEM})
			if err := s.left(was, nowChain(t, d)); err != nil {
				t.Fatalf("the run that refused to go over the one cancelled after %s: %s", after, err)
			}
			if still, _, _ := running.Inventory(); still != kept {
				t.Fatalf("the run that refused to go over the one cancelled after %s left %d things on the device, and there were %d", after, still, kept)
			}
			t.Logf("cancelled after %s: the end is open, and the next run refused to go over it", after)
			refused++
			first := "the first run on a fresh device"
			if recovery {
				if counted && kept == 0 {
					t.Fatalf("cancelled after %s: the next run asks for a look at the device, and nothing is left there", after)
				}
				first = "the run after the recovery"
				running.Recover()
			} else {
				secrets = s.secrets(Start(t, s.Name, s.Options))
				d = s.Build(t)
			}
			if next, err = renew(d, rsa, nil); err != nil {
				t.Fatalf("%s: %s", first, shown(err, secrets, next.KeyPEM))
			}
		}
		Serves(t, d, next)
		served, was = next, nowChain(t, d)
		if err := s.left(nil, was, next); err != nil {
			t.Fatalf("the run after the one cancelled after %s: %s", after, err)
		}
	}
	if refused == len(moments) {
		t.Error("after every cancelled run the next one refused to go on")
	}
}

// ended checks that what is served after a run with c fits what the run
// said: c after a success, the chain from before after a definite failure,
// and either when the outcome is open. note tells of a contradiction that
// OutcomeIssue covers.
func (s Script) ended(was, now []*x509.Certificate, c certpush.Certificate, err error) (note string, _ error) {
	if err == nil {
		return "", s.left(nil, now, c)
	}
	if !definite(err) {
		return "", s.left(was, now, c)
	}
	wrong := s.left(was, now)
	var refusal interface{ DeviceRefused() }
	if wrong == nil || s.OutcomeIssue == 0 || errors.As(err, &refusal) || s.left(nil, now, c) != nil {
		return "", wrong
	}
	return fmt.Sprintf("the error reads as definite, but the new certificate is served: known, issue #%d", s.OutcomeIssue), nil
}

// left checks what a run left: now must be all of the chain that was served
// before, or the leaf of one of may with its own chain.
func (s Script) left(was, now []*x509.Certificate, may ...certpush.Certificate) error {
	for _, c := range may {
		if len(c.CertPEM) == 0 || !is(now[0], c) {
			continue
		}
		if len(now) != s.Chain {
			return fmt.Errorf("the new certificate is served in a chain of %d, want %d", len(now), s.Chain)
		}
		rest := c.ChainPEM
		for _, got := range now[1:] {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil || !bytes.Equal(b.Bytes, got.Raw) {
				return errors.New("the new certificate is served with another chain than its own")
			}
		}
		return nil
	}
	switch {
	case len(was) == 0 || !now[0].Equal(was[0]):
		return errors.New("another certificate is served than the old one or the new one")
	case !slices.EqualFunc(was, now, (*x509.Certificate).Equal):
		return errors.New("the old certificate is served with another chain than before")
	}
	return nil
}

// mayRefuse says whether next, the error of the run after one that was
// cancelled with err, is a provider's care about a change whose outcome is
// unknown, and says for certain that it changed nothing itself.
func mayRefuse(err, next error) bool {
	return errors.Is(err, certpush.ErrOutcomeUnknown) && definite(next)
}

// fail checks that a failed run says what went wrong, leaves the device
// serving the right certificate, tells no secrets, and that the next run
// works.
func (s Script) fail(t *testing.T, f Failure) {
	var log bytes.Buffer
	o := s.Options
	o.Log = &log
	e := Start(t, s.Name, o)
	secrets := s.secrets(e)
	for k, v := range f.Env {
		secrets = append(secrets, secretSettings([]string{k + "=" + v})...)
	}
	good := s.Build(t)
	first, err := renew(good, true, nil)
	if err != nil {
		t.Fatal(shown(err, secrets, first.KeyPEM))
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
		t.Fatalf("want an error with %q, got %s", f.Want, shown(err, secrets, next.KeyPEM))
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
	// The next run works, also when it changes the key type, and so does
	// the one after it, which changes it back.
	after, afterErr := renew(good, s.RSAOnly, nil)
	if afterErr != nil {
		t.Fatalf("the run after the failure: %s", shown(afterErr, secrets, after.KeyPEM))
	}
	Serves(t, good, after)
	back, backErr := renew(good, true, nil)
	if backErr != nil {
		t.Fatalf("the second run after the failure: %s", shown(backErr, secrets, back.KeyPEM))
	}
	Serves(t, good, back)
	e.Close() // before reading the log it writes

	keys := [][]byte{first.KeyPEM, next.KeyPEM, after.KeyPEM, back.KeyPEM}
	report(t, "the error", err.Error(), secrets, keys)
	report(t, "the fake's log", log.String(), secrets, keys)
}

// report fails the test for each kind of secret in text, by name only.
func report(t interface{ Errorf(string, ...any) }, where, text string, secrets []string, keys [][]byte) {
	for _, what := range leaks(text, secrets, keys) {
		t.Errorf("%s tells %s", where, what)
	}
}

// shown is err for a test's output, or the kinds of secret in it.
func shown(err error, secrets []string, keys ...[]byte) string {
	if err == nil {
		return "no error"
	}
	if found := leaks(err.Error(), secrets, keys); len(found) > 0 {
		return "an error that tells " + strings.Join(found, " and ")
	}
	return err.Error()
}

// secrets are the script's own and the login of the fake it runs on.
func (s Script) secrets(e *fakedev.Fake) []string {
	return append(slices.Clone(s.Secrets), secretSettings(e.Env())...)
}

// secretSetting are the names of settings whose value nobody may see.
var secretSetting = regexp.MustCompile(`^CERTPUSH_[A-Z0-9_]+_(PASSWORD|PASSPHRASE|KEY|TOKEN|SECRET)$`)

// secretSettings returns the values of env's settings that are secret.
func secretSettings(env []string) []string {
	var out []string
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		// INSECURE_HOST_KEY is a switch.
		if v != "" && secretSetting.MatchString(k) && !strings.HasSuffix(k, "_INSECURE_HOST_KEY") {
			out = append(out, v)
		}
	}
	return out
}

// leaks names the kinds of secret that text tells, from secrets and from the
// private keys in keys, which are PEM. A key counts without its header lines too, however its
// base64 is wrapped, and in the older formats some providers send.
func leaks(text string, secrets []string, keys [][]byte) []string {
	var out []string
	if strings.Contains(text, "PRIVATE KEY-----") {
		out = append(out, "a private key")
	}
	if slices.ContainsFunc(secrets, func(s string) bool { return strings.Contains(text, s) }) {
		out = append(out, "a login or another secret of the script")
	}
	flat := strings.NewReplacer("\r", "", "\n", "", `\r`, "", `\n`, "", " ", "", "\t", "").Replace(text)
	if slices.ContainsFunc(keys, func(k []byte) bool {
		return slices.ContainsFunc(keyPieces(k), func(p string) bool { return strings.Contains(flat, p) })
	}) {
		out = append(out, "the text of a private key")
	}
	return out
}

// keyPieces returns pieces of a PEM private key's base64 text, for each
// format it can be written in: how it starts, and its private number. The
// rest is left out because the certificate has the same public key.
func keyPieces(keyPEM []byte) []string {
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return nil // the device made the key
	}
	var ders [][]byte
	var secret []byte
	add := func(der []byte, err error) {
		if err == nil {
			ders = append(ders, der)
		}
	}
	rsaKey, err := x509.ParsePKCS1PrivateKey(b.Bytes)
	ecKey, ecErr := x509.ParseECPrivateKey(b.Bytes)
	if key, err8 := x509.ParsePKCS8PrivateKey(b.Bytes); err8 == nil {
		if k, ok := key.(*rsa.PrivateKey); ok {
			rsaKey, err = k, nil
		}
		if k, ok := key.(*ecdsa.PrivateKey); ok {
			ecKey, ecErr = k, nil
		}
	}
	switch {
	case err == nil:
		secret = rsaKey.D.Bytes()
		add(x509.MarshalPKCS1PrivateKey(rsaKey), nil)
		add(x509.MarshalPKCS8PrivateKey(rsaKey))
	case ecErr == nil:
		secret, _ = ecKey.Bytes()
		add(x509.MarshalECPrivateKey(ecKey))
		add(x509.MarshalPKCS8PrivateKey(ecKey))
	}
	const n = 32 // characters, for 24 bytes
	var out []string
	for _, der := range ders {
		out = append(out, base64.StdEncoding.EncodeToString(der)[:n])
		// Base64 writes three bytes at a time, so pieces start at one.
		at := bytes.Index(der, secret)
		if len(secret) == 0 || at < 0 {
			continue
		}
		for i := (at + 2) / 3 * 3; i+n/4*3 <= at+len(secret); i += n / 4 * 3 {
			out = append(out, base64.StdEncoding.EncodeToString(der[i:i+n/4*3]))
		}
	}
	return out
}
