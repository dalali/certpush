package devtest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
)

// Hard is the script of harder cases for a real device: certificates out of
// the ordinary, wrong settings, a connection that breaks at any point of a
// run, runs at the same time, many renewals and restarts. Like Real, it only
// does what a user, a network or a power cut could do, and its output holds
// its own words only, never the device's.
//
// What each case asks for is the same everywhere: a run that says it worked
// has its certificate served, with its chain; a run that says it failed
// leaves the old one served; and whatever happened, the next run works.
type Hard struct {
	Real
	// Parts are the parts to run, of "certificates", "repeat", "connection"
	// and "settings". Default all four, in that order: a device can lock
	// the login out after the last one.
	Parts []string
	// Refuses names the cases of the certificates part that this device is
	// known to refuse, so that a refusal passes and a success is reported.
	Refuses []string
	// Stops names the cases of that part in which certpush itself stops
	// before it changes anything: it must refuse them for certain, and
	// leave what is served, Count and Kept as they were. StopReason is what
	// its message then says, so that no other failure passes for it.
	Stops      []string
	StopReason string
	// Bugs names cases that fail because of a bug in certpush that isn't
	// fixed yet, with a word on it. They aren't tried; the fix takes them
	// out.
	Bugs map[string]string
	// Limits names cases that can't work on this device, and why.
	Limits map[string]string
	// Timeout ends a single run. Default 5 minutes.
	Timeout time.Duration
	// Budget is the time for the whole script. Cases that don't fit are
	// reported as not run, and the script then fails as incomplete. 0 is no
	// limit.
	Budget time.Duration
	// Cuts is how many times the connection is cut, and Cancels how many
	// times a run is cancelled, both spread over a run. Defaults 12 and 6.
	Cuts, Cancels int
	// CutTimeout ends a run whose connection was cut. Default 1 minute.
	CutTimeout time.Duration
	// Grace is how much longer such a run may take to clean up after
	// itself. Default half of CutTimeout.
	Grace time.Duration
	// Renewals is how many renewals follow each other. Default 10.
	Renewals int
	// Pause is the time between two renewals in a row, and between two looks
	// at a device that isn't back yet. Default 1 second, since some software
	// reads a file again only when its time has changed, in whole seconds.
	Pause time.Duration
	// Away is how long the longer breaks of a connection last. Default 3
	// seconds.
	Away time.Duration
	// Restart restarts the device or its web server, the way a reboot
	// does. Nil skips the cases that need it.
	Restart func(context.Context) error
	// Count returns how many things certpush has left on the device
	// (certificates, files). Nil skips the check for leftovers.
	Count func(context.Context) (int, error)
	// Kept lists what has to stay on the device, such as the certificates of
	// one where certpush removes none: a renewal may only add to it. An empty
	// list is an error. Nil skips that check.
	Kept func(context.Context) ([]string, error)
	// Recover does what certpush's own message asks the operator to do
	// after a run whose end it couldn't see. It must first make sure that
	// nothing of that run is still going on, and return an error, with
	// nothing changed, when it can't. Nil when there is no such step.
	Recover func(context.Context) error
	// AsksRecovery says whether an error of certpush's asks for that step.
	// The step is then done after no other error. Nil does it after each one.
	AsksRecovery func(error) bool
	// StickyKeys is set for software whose reload keeps an ECDSA certificate
	// next to a new RSA one and goes on serving it until a restart. The
	// script then restarts it after each certificate that isn't RSA, and
	// reports that in a case of its own.
	StickyKeys bool
	// Trust is set for a provider that logs in on the address it changes and
	// checks its certificate: it makes that provider trust these root
	// certificates. The certificates then also have the loopback address in
	// them, and the ones that would lock certpush out are left out.
	Trust func(roots []byte) error
	// RelayPort is the port of the relay that breaks connections, for a
	// device that only answers to certain addresses. Empty takes any.
	RelayPort string
	// Settings are changed settings that must make a run fail and leave
	// the device as it was. WrongSettings makes the usual ones.
	Settings []Setting

	started time.Time
	results []Result
	hurt    bool                    // the last case left the device in doubt
	sick    int                     // how many times in a row it didn't come back
	gone    bool                    // it was too often
	fresh   bool                    // it has restarted, and nothing has waited for its login yet
	normal  time.Duration           // from the start of a run until its certificate is served
	ran     time.Duration           // the run alone
	last    certpush.Certificate    // what was installed last
	was     []*x509.Certificate     // what mark or glance saw served
	chains  []byte                  // the intermediates that trusts has added
	pair    [2]certpush.Certificate // what the last two competing runs had
}

// Setting is a changed setting, for one run. With Restart set, the device is
// restarted after it, to show that nothing of the failed run waits on disk.
type Setting struct {
	Name    string
	Env     map[string]string
	Restart bool
	// Login is set when the device itself has to refuse it.
	Login bool
}

// Result is how one case ended, in the script's own words.
type Result struct {
	Case, Outcome string
	State         State
}

// State says whether a case was tried, and how it went.
type State string

const (
	Passed   State = "passed"
	Failed   State = "failed"
	NotRun   State = "not run"      // the script is incomplete without it
	NoWay    State = "not possible" // this device or its set-up has no way to try it
	noReboot       = "nothing here can restart it"
)

// Totals counts the results by state, as one line.
func Totals(results []Result) string {
	n := map[State]int{}
	for _, r := range results {
		n[r.State]++
	}
	return fmt.Sprintf("%d cases: %d passed, %d failed, %d not run, %d not possible",
		len(results), n[Passed], n[Failed], n[NotRun], n[NoWay])
}

// Run runs the script and returns a line for each case.
func (h *Hard) Run(t *testing.T) []Result {
	if h.Domain == "" {
		h.Domain = Domain
	}
	set := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	set(&h.Wait, 3*time.Minute)
	set(&h.Quiet, 2*time.Second)
	set(&h.Timeout, 5*time.Minute)
	set(&h.CutTimeout, time.Minute)
	set(&h.Grace, h.CutTimeout/2)
	set(&h.Pause, time.Second)
	set(&h.Away, 3*time.Second)
	if h.Cuts == 0 {
		h.Cuts = 12
	}
	if h.Cancels == 0 {
		h.Cancels = 6
	}
	if h.Renewals == 0 {
		h.Renewals = 10
	}
	if h.Parts == nil {
		h.Parts = []string{"certificates", "repeat", "connection", "settings"}
	}
	if h.Trust != nil {
		h.own = func(rsa bool) (certpush.Certificate, error) {
			s := testcert.Shape{Names: []string{h.Domain}, IPs: []net.IP{net.IPv4(127, 0, 0, 1)}}
			if !rsa {
				s.Key = "p256"
			}
			c := shaped(s)()
			return c, h.trusts(c)
		}
	}
	h.started = time.Now()
	ok := t.Run("start", func(t *testing.T) {
		if !h.reachable(10 * time.Second) {
			t.Log("nothing answers on HTTPS before the first install")
		}
		run := h.prepare(t, h.device(t))
		ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
		defer cancel()
		start := time.Now()
		c, err := run(ctx)
		if err != nil {
			t.Fatal(h.kind("installing a certificate", err))
		}
		h.ran = time.Since(start)
		h.serves(t, c)
		h.normal = time.Since(start)
	})
	if !ok {
		t.Fatal("an ordinary install fails, so the harder cases weren't tried")
	}
	for _, p := range h.Parts {
		switch p {
		case "certificates":
			h.certificates(t)
		case "repeat":
			h.repeat(t)
		case "connection":
			h.connection(t)
		case "settings":
			h.settings(t)
		default:
			t.Errorf("no part %q", p)
		}
	}
	if _, isCSR := h.device(t).(certpush.CSRDevice); slices.Contains(h.Parts, "certificates") && !isCSR {
		h.halfChain(t)
	}
	missed := 0
	for _, r := range h.results {
		if r.State == NotRun {
			missed++
		}
	}
	if missed > 0 {
		t.Errorf("incomplete: %d cases weren't run", missed)
	}
	return h.results
}

// skip lists cases that can't be tried.
func (h *Hard) skip(s State, why string, names ...string) {
	for _, n := range names {
		h.results = append(h.results, Result{n, why, s})
	}
}

// late says whether the time is up.
func (h *Hard) late() bool { return h.Budget > 0 && time.Since(h.started) > h.Budget }

// notTried is what a case returns when it couldn't get to what it is about.
const notTried = "not run: "

// cantTell is what a case returns when it was tried, but what came of it
// can't be seen from here.
const cantTell = "not possible: "

// step runs one case. f returns the outcome.
func (h *Hard) step(t *testing.T, name string, f func(t *testing.T) string) {
	if h.late() {
		h.skip(NotRun, "out of time", name)
		return
	}
	if why, ok := h.Bugs[name]; ok {
		h.skip(NoWay, "bug: "+why, name)
		return
	}
	if why, ok := h.Limits[name]; ok {
		h.skip(NoWay, why, name)
		return
	}
	if h.hurt && !h.gone {
		if t.Run("back to normal", func(t *testing.T) { h.heal(t) }) {
			h.sick, h.hurt = 0, false
		} else {
			h.sick++
			h.gone = h.sick == 3
			if !h.gone {
				h.skip(NotRun, "the device wasn't back after an earlier case", name)
				return
			}
		}
	}
	if h.gone {
		h.skip(NotRun, "the device didn't come back after an earlier case", name)
		return
	}
	h.settle(t)
	var outcome string
	ok := t.Run(name, func(t *testing.T) {
		outcome = f(t)
		if !t.Failed() {
			t.Log(outcome)
		}
	})
	state := Passed
	if why, missed := strings.CutPrefix(outcome, notTried); missed {
		state, outcome = NotRun, why
	} else if why, hidden := strings.CutPrefix(outcome, cantTell); hidden {
		state, outcome = NoWay, why
	}
	if !ok {
		h.hurt = true
		state = Failed
	}
	h.results = append(h.results, Result{name, outcome, state})
}

// heal brings the device back after a failed case: an ordinary install,
// after a restart when that alone doesn't work.
func (h *Hard) heal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
	defer cancel()
	if c, err := h.renew(ctx, h.device(t), true, nil); err == nil {
		if _, ok := h.within(t, c, h.soon()); ok {
			return
		}
	}
	if h.Recover != nil {
		_ = h.Recover(ctx)
	}
	if h.Restart != nil {
		_ = h.Restart(ctx)
		h.reachable(h.Wait)
	}
	h.ready(t)
}

// still checks that the device serves what it did before. Nothing has
// changed, so it needn't wait as long as for a restart.
func (h *Hard) still(t *testing.T, before *x509.Certificate) {
	t.Helper()
	r := h.Real
	r.Wait = h.soon()
	chain := r.steady(t, func([]*x509.Certificate) error { return nil })
	if !chain[0].Equal(before) {
		t.Error("a failed run changed the served certificate")
	} else if len(h.was) > 0 && h.was[0].Equal(before) {
		h.unchanged(t, chain)
	}
}

// unchanged checks that chain is the one that mark or glance saw.
func (h *Hard) unchanged(t *testing.T, chain []*x509.Certificate) {
	t.Helper()
	if !slices.EqualFunc(h.was, chain, (*x509.Certificate).Equal) {
		t.Error("a failed run changed the chain of the served certificate")
	}
}

// chained checks that chain is c's own.
func (h *Hard) chained(t *testing.T, chain []*x509.Certificate, c certpush.Certificate) {
	t.Helper()
	if p := h.chainProblem(chain, c); p != "" {
		t.Error(p)
	}
}

// mark returns the certificate served now, and keeps its chain for still.
func (h *Hard) mark(t *testing.T) *x509.Certificate {
	t.Helper()
	h.was = h.steady(t, func([]*x509.Certificate) error { return nil })
	return h.was[0]
}

// soon is enough for the device to serve what an install gave it.
func (h *Hard) soon() time.Duration { return min(max(4*h.normal, 30*time.Second), h.Wait) }

// outcome waits until one of the certificates of the runs that worked is
// served, since a device can take a moment, and returns what is served.
func (h *Hard) outcome(t *testing.T, worked ...certpush.Certificate) []*x509.Certificate {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), h.soon())
	defer cancel()
	addr := h.device(t).Address()
	for len(worked) > 0 && ctx.Err() == nil {
		if got, err := certpush.Served(ctx, addr, h.Domain); err == nil &&
			slices.ContainsFunc(worked, func(c certpush.Certificate) bool { return is(got, c) }) {
			break
		}
		time.Sleep(h.pause())
	}
	return h.steady(t, func([]*x509.Certificate) error { return nil })
}

func (h *Hard) reachable(wait time.Duration) bool {
	d, err := h.Build()
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for ctx.Err() == nil {
		if _, err := certpush.Served(ctx, d.Address(), h.Domain); err == nil {
			return true
		}
		time.Sleep(h.Pause)
	}
	return false
}

// wish is what should happen to a certificate.
type wish int

const (
	take   wish = iota // an ACME CA hands out such certificates, so a refusal is a finding
	either             // both a refusal and a success are fine
	refuse             // no device can serve it, so nothing may change
	stop               // certpush sees beforehand that this device can't, so nothing may change
)

type certCase struct {
	name string
	wish wish
	cert func() certpush.Certificate
	// server is the name to ask for, when it isn't the domain.
	server string
	// loose is set when the chain itself is out of the ordinary, so that
	// software may leave something out of it or put it in order.
	loose bool
}

func shaped(s testcert.Shape) func() certpush.Certificate {
	return func() certpush.Certificate {
		leaf, chain, key := testcert.Make(s)
		return certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
	}
}

// lockOut are the cases with a certificate that no client accepts.
var lockOut = []string{"no intermediate", "expired", "not valid yet", "another name only", "another CA's intermediate"}

// certCases are the certificates out of the ordinary.
func certCases(domain string, ips []net.IP) []certCase {
	one := []string{domain}
	with := func(f func(*testcert.Shape)) func() certpush.Certificate {
		s := testcert.Shape{Names: one, IPs: ips}
		f(&s)
		return shaped(s)
	}
	changed := func(f func(*certpush.Certificate)) func() certpush.Certificate {
		return func() certpush.Certificate {
			c := shaped(testcert.Shape{Names: one, IPs: ips})()
			f(&c)
			return c
		}
	}
	_, parent, _ := strings.Cut(domain, ".")
	many := []string{domain}
	for i := range 99 {
		many = append(many, fmt.Sprintf("host-%02d.%s", i, domain))
	}
	label := strings.Repeat("a", 63)
	long := strings.Join([]string{label, label, label, "example.com"}, ".")
	other := "other-name.example.net"
	crlf := func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")) }
	short := func(b []byte) []byte { return append(slices.Clone(b[:len(b)/2]), '\n') }
	return []certCase{
		{name: "RSA 3072 key", cert: with(func(s *testcert.Shape) { s.Key = "rsa3072" })},
		{name: "RSA 4096 key", cert: with(func(s *testcert.Shape) { s.Key = "rsa4096" })},
		{name: "ECDSA P-256 key", cert: with(func(s *testcert.Shape) { s.Key = "p256" })},
		{name: "ECDSA P-384 key", cert: with(func(s *testcert.Shape) { s.Key = "p384" })},
		{name: "ECDSA P-521 key", wish: either, cert: with(func(s *testcert.Shape) { s.Key = "p521" })},
		{name: "Ed25519 key", wish: either, cert: with(func(s *testcert.Shape) { s.Key = "ed25519" })},
		{name: "RSA key as PKCS #1", cert: with(func(s *testcert.Shape) { s.OldKeyPEM = true })},
		{name: "ECDSA key as SEC 1", cert: with(func(s *testcert.Shape) { s.Key, s.OldKeyPEM = "p256", true })},
		{name: "RSA CA", cert: with(func(s *testcert.Shape) { s.RSACA = true })},
		{name: "ECDSA key from an RSA CA", cert: with(func(s *testcert.Shape) { s.Key, s.RSACA = "p256", true })},
		{name: "two intermediates", cert: with(func(s *testcert.Shape) { s.Intermediates = 2 })},
		{name: "three intermediates", cert: with(func(s *testcert.Shape) { s.Intermediates = 3 })},
		{name: "ten intermediates", wish: either, cert: with(func(s *testcert.Shape) { s.Intermediates = 10 })},
		{name: "intermediates in the wrong order", wish: either, loose: true, cert: func() certpush.Certificate {
			c := shaped(testcert.Shape{Names: one, IPs: ips, Intermediates: 2})()
			a, b := certpush.SplitLeaf(c.ChainPEM)
			c.ChainPEM = append(b, a...)
			return c
		}},
		{name: "one intermediate after ten", cert: with(func(*testcert.Shape) {})},
		{name: "no intermediate", wish: either, loose: true, cert: with(func(s *testcert.Shape) { s.Intermediates = -1 })},
		{name: "root in the chain", wish: either, loose: true, cert: with(func(s *testcert.Shape) { s.WithRoot = true })},
		{name: "chain in the certificate file", cert: changed(func(c *certpush.Certificate) { c.CertPEM, c.ChainPEM = c.FullChain(), nil })},
		{name: "wildcard and name", cert: with(func(s *testcert.Shape) { s.Names = []string{domain, "*." + parent} })},
		{name: "wildcard first", wish: either, cert: with(func(s *testcert.Shape) { s.Names = []string{"*." + parent, domain} })},
		{name: "100 names", cert: with(func(s *testcert.Shape) { s.Names = many })},
		{name: "201-character name", cert: with(func(s *testcert.Shape) { s.Names = []string{domain, long} })},
		{name: "international name and capitals", cert: with(func(s *testcert.Shape) {
			s.Names = []string{domain, "xn--bcher-kva.example.com", "Upper-Case.Example.COM"}
		})},
		{name: "name and IP addresses", cert: with(func(s *testcert.Shape) {
			s.IPs = append([]net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10")}, ips...)
		})},
		{name: "empty subject", cert: with(func(s *testcert.Shape) { s.NoCN = true })},
		// Let's Encrypt's tlsserver and shortlived profiles leave both out:
		// https://letsencrypt.org/docs/profiles/
		{name: "no key identifier", cert: with(func(s *testcert.Shape) { s.NoKeyID = true })},
		{name: "another without a key identifier", cert: with(func(s *testcert.Shape) { s.NoKeyID = true })},
		{name: "no key identifier, other common name", cert: with(func(s *testcert.Shape) {
			s.CN, s.NoKeyID = "common-name."+parent, true
			s.Names = []string{domain, s.CN} // some software goes by the first one
		})},
		{name: "empty subject, no key identifier", cert: with(func(s *testcert.Shape) { s.NoCN, s.NoKeyID = true, true })},
		{name: "another with neither", cert: with(func(s *testcert.Shape) { s.NoCN, s.NoKeyID = true, true })},
		{name: "name in the subject only", wish: either, cert: with(func(s *testcert.Shape) { s.OnlyCN = true })},
		{name: "RSA key for signatures only", cert: with(func(s *testcert.Shape) { s.SignOnly = true })},
		{name: "six-day certificate", cert: with(func(s *testcert.Shape) { s.To = 6 * 24 * time.Hour })},
		{name: "397-day certificate", cert: with(func(s *testcert.Shape) { s.To = 397 * 24 * time.Hour })},
		{name: "Windows line ends", cert: changed(func(c *certpush.Certificate) {
			c.CertPEM, c.ChainPEM, c.KeyPEM = crlf(c.CertPEM), crlf(c.ChainPEM), crlf(c.KeyPEM)
		})},
		{name: "no line end after the last line", cert: changed(func(c *certpush.Certificate) {
			c.CertPEM, c.ChainPEM, c.KeyPEM = bytes.TrimSpace(c.CertPEM), bytes.TrimSpace(c.ChainPEM), bytes.TrimSpace(c.KeyPEM)
		})},
		{name: "text before the certificates", wish: either, loose: true, cert: changed(func(c *certpush.Certificate) {
			c.CertPEM = append([]byte("subject=certpush test\n"), c.CertPEM...)
			c.ChainPEM = append([]byte("issuer=certpush test\n"), c.ChainPEM...)
		})},
		{name: "expired", wish: either, cert: with(func(s *testcert.Shape) { s.From, s.To = -24*time.Hour, -time.Hour })},
		{name: "not valid yet", wish: either, cert: with(func(s *testcert.Shape) { s.From, s.To = time.Hour, 24*time.Hour })},
		{name: "another name only", wish: either, server: other, cert: with(func(s *testcert.Shape) { s.Names = []string{other} })},
		{name: "another CA's intermediate", wish: either, loose: true, cert: changed(func(c *certpush.Certificate) {
			c.ChainPEM = shaped(testcert.Shape{Names: one})().ChainPEM
		})},
		{name: "another certificate's key", wish: refuse, cert: changed(func(c *certpush.Certificate) {
			c.KeyPEM = shaped(testcert.Shape{Names: one})().KeyPEM
		})},
		{name: "RSA certificate with an ECDSA key", wish: refuse, cert: changed(func(c *certpush.Certificate) {
			c.KeyPEM = shaped(testcert.Shape{Names: one, Key: "p256"})().KeyPEM
		})},
		{name: "no key", wish: refuse, cert: changed(func(c *certpush.Certificate) { c.KeyPEM = nil })},
		{name: "half a key", wish: refuse, cert: changed(func(c *certpush.Certificate) { c.KeyPEM = short(c.KeyPEM) })},
		{name: "encrypted key", wish: refuse, cert: changed(func(c *certpush.Certificate) {
			noise := make([]byte, 1200) // nothing can decrypt it, which is the point
			_, _ = rand.Read(noise)
			c.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: noise})
		})},
		{name: "half a certificate", wish: refuse, cert: changed(func(c *certpush.Certificate) { c.CertPEM = short(c.CertPEM) })},
		{name: "no certificate", wish: refuse, cert: changed(func(c *certpush.Certificate) { c.CertPEM, c.ChainPEM = nil, nil })},
		{name: "intermediate before the certificate", wish: refuse, cert: changed(func(c *certpush.Certificate) {
			c.CertPEM, c.ChainPEM = c.ChainPEM, c.CertPEM
		})},
	}
}

// trusts makes certpush trust c's CA, for when the device serves c. One that
// serves the leaf alone needs the intermediates on this side too.
func (h *Hard) trusts(c certpush.Certificate) error {
	if h.LeafOnly {
		h.chains = append(h.chains, issuers(c, testcert.Roots())...)
	}
	return h.Trust(append(testcert.Roots(), h.chains...))
}

// issuers returns the intermediates in c that lead to one of roots: CA
// certificates, never the leaf or what can't be read.
func issuers(c certpush.Certificate, roots []byte) (found []byte) {
	trusted, between := x509.NewCertPool(), x509.NewCertPool()
	trusted.AppendCertsFromPEM(roots)
	var all []*x509.Certificate
	for rest := append(append(bytes.Clone(c.CertPEM), '\n'), c.ChainPEM...); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		ca, err := x509.ParseCertificate(b.Bytes)
		if b.Type != "CERTIFICATE" || err != nil || !ca.BasicConstraintsValid || !ca.IsCA || bytes.Equal(ca.RawIssuer, ca.RawSubject) {
			continue
		}
		all = append(all, ca)
		between.AddCert(ca)
	}
	for _, ca := range all {
		if _, err := ca.Verify(x509.VerifyOptions{Roots: trusted, Intermediates: between, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
			found = append(found, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
		}
	}
	return found
}

// halfChain installs a certificate whose intermediate is cut short. It comes
// after everything else, since a device that manages itself over the address
// this breaks doesn't come back from it.
func (h *Hard) halfChain(t *testing.T) {
	const name = "half an intermediate"
	h.step(t, name, func(t *testing.T) string {
		s := testcert.Shape{Names: []string{h.Domain}}
		if h.Trust != nil {
			s.IPs = []net.IP{net.IPv4(127, 0, 0, 1)}
		}
		c := shaped(s)()
		c.ChainPEM = append(slices.Clone(c.ChainPEM[:len(c.ChainPEM)/2]), '\n')
		return h.judge(t, certCase{name: name, wish: either, loose: true}, c, func(ctx context.Context, d certpush.Device) error {
			return d.(certpush.Uploader).Install(ctx, c)
		})
	})
}

func (h *Hard) certificates(t *testing.T) {
	if _, ok := h.device(t).(certpush.CSRDevice); ok {
		h.requests(t)
		return
	}
	var ips []net.IP
	if h.Trust != nil {
		ips = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	for _, c := range certCases(h.Domain, ips) {
		if h.Trust != nil && slices.Contains(lockOut, c.name) {
			h.skip(NoWay, "certpush checks this device's certificate, so it couldn't log in again", c.name)
			continue
		}
		if h.RSAOnly && (strings.HasPrefix(c.name, "ECDSA") || strings.HasPrefix(c.name, "Ed25519")) {
			c.wish = refuse
		} else if slices.Contains(h.Stops, c.name) {
			c.wish = stop
		} else if slices.Contains(h.Refuses, c.name) {
			c.wish = either
		}
		h.step(t, c.name, func(t *testing.T) string {
			cert := c.cert()
			if h.Trust != nil {
				if err := h.trusts(cert); err != nil {
					t.Fatal("making certpush trust the certificate failed")
				}
			}
			out := h.judge(t, c, cert, func(ctx context.Context, d certpush.Device) error {
				return d.(certpush.Uploader).Install(ctx, cert)
			})
			if c.server != "" {
				h.install(t, true) // the other cases ask for the domain again
			}
			if leaf, err := certpush.LeafFromPEM(cert.FullChain()); h.StickyKeys && err == nil && leaf.PublicKeyAlgorithm != x509.RSA {
				// Only an RSA certificate on disk makes the restart forget it.
				ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
				defer cancel()
				_, _ = h.renew(ctx, h.device(t), true, nil)
				h.restart(t)
				h.reachable(h.Wait)
			}
			return out
		})
	}
	h.step(t, "ordinary certificate after all of these", func(t *testing.T) string {
		h.install(t, true)
		return "served"
	})
	if h.Restart == nil {
		h.skip(NoWay, noReboot, "restart after a refused certificate")
	} else {
		h.step(t, "restart after a refused certificate", func(t *testing.T) string {
			before := h.install(t, true)
			ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
			defer cancel()
			if _, err := h.renew(ctx, h.device(t), true, OtherKey); err == nil {
				t.Error("a key that doesn't belong to the certificate was taken")
			}
			h.restart(t)
			h.serves(t, before)
			return "the old one is served again"
		})
	}
}

// judge installs a certificate and holds the result against the wish.
func (h *Hard) judge(t *testing.T, c certCase, cert certpush.Certificate, run func(context.Context, certpush.Device) error) string {
	before := h.glance(t)
	if c.wish == stop {
		left, kept := h.count(t), h.kept(t)
		defer func() {
			if n := h.count(t); n != left {
				t.Errorf("%d things of certpush are on the device, %d before", n, left)
			}
			if now := h.kept(t); !slices.Equal(now, kept) {
				t.Errorf("the device has %d things that certpush should leave alone, %d before, or others", len(now), len(kept))
			}
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
	defer cancel()
	err := run(ctx, h.device(t))
	if err != nil {
		h.tells(t, err, cert.KeyPEM)
		if c.wish == stop && (h.StopReason == "" || !strings.Contains(err.Error(), h.StopReason)) {
			t.Error("certpush should have stopped by itself, but its message gives another reason")
		}
		if c.wish == take {
			t.Error(h.kind("it was refused, although a CA can hand out such a certificate", err))
		} else {
			t.Log(h.kind("the run failed", err))
		}
		if definite(err) {
			h.still(t, before)
			return "refused, and the old one is still served"
		}
		if c.wish == stop {
			t.Error("certpush should have stopped before it changed anything, but it can't say how the run ended")
		}
		// No clear answer: a certificate that can be served may be.
		switch chain := h.steady(t, func([]*x509.Certificate) error { return nil }); {
		case c.wish != refuse && is(chain[0], usual(cert)):
			if !c.loose {
				h.chained(t, chain, usual(cert))
			}
			return "failed with an open end, new one served"
		case !chain[0].Equal(before):
			t.Error("a failed run changed the served certificate")
		default:
			h.unchanged(t, chain)
		}
		return "failed with an open end, old one served"
	}
	if c.wish == refuse || c.wish == stop {
		t.Error("certpush said that it worked")
	}
	r := h.Real
	if c.server != "" {
		r.Domain = c.server
	}
	if c.wish == either {
		chain, ok := r.within(t, cert, h.soon())
		late := ""
		if !ok && h.StickyKeys {
			h.restart(t)
			chain, ok = r.within(t, cert, h.Wait)
			late = ", but only after a restart"
		}
		if !ok && c.server != "" {
			// Software that has one certificate for a site serves it when it
			// is asked for the site's own name.
			chain, ok = h.within(t, cert, h.soon())
		}
		if !ok && c.server != "" {
			// Software that keeps a certificate for each name has taken it
			// for that name, which nothing here uses.
			h.still(t, before)
			return cantTell + "taken, probably for the other name, which nothing here serves; the old one is still served"
		}
		if !ok {
			t.Error("certpush said that it worked, but the certificate isn't served")
			h.still(t, before)
			return "said to work, but the old one is still served"
		}
		wrong := r.chainProblem(chain, usual(cert))
		switch {
		case wrong == "":
			return "served with its chain" + late
		case !c.loose:
			t.Error(wrong)
			return "served with another chain"
		}
		return fmt.Sprintf("served%s, but not with the chain as it was given: %d after it", late, len(chain)-1)
	}
	if c.wish == refuse {
		h.still(t, before)
		return "said to work"
	}
	r.serves(t, usual(cert))
	return "served with its chain"
}

// glance returns the certificate served at this moment. The case before has
// already waited until it was steady, and when a glance fails, now waits.
func (h *Hard) glance(t *testing.T) *x509.Certificate {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if chain, err := certpush.ServedChain(ctx, h.device(t).Address(), h.Domain); err == nil {
		h.was = chain
		return chain[0]
	}
	return h.mark(t)
}

// within says whether c is served within the time, and returns the
// certificates that are.
func (r Real) within(t *testing.T, c certpush.Certificate, wait time.Duration) (chain []*x509.Certificate, ok bool) {
	t.Helper()
	addr := r.device(t).Address()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	var since time.Time
	for ctx.Err() == nil {
		got, err := certpush.ServedChain(ctx, addr, r.Domain)
		switch {
		case err != nil || !is(got[0], usual(c)):
			since = time.Time{}
		case since.IsZero():
			since = time.Now()
		case time.Since(since) >= r.Quiet:
			return got, true
		}
		time.Sleep(r.pause())
	}
	return nil, false
}

// usual returns c with its leaf alone in CertPEM and written the usual way.
func usual(c certpush.Certificate) certpush.Certificate {
	leaf, chain := certpush.SplitLeaf(c.FullChain())
	return certpush.Certificate{CertPEM: normal(leaf), ChainPEM: chain, KeyPEM: c.KeyPEM}
}

// normal writes the first PEM block in b the way Go does.
func normal(b []byte) []byte {
	p, _ := pem.Decode(b)
	if p == nil {
		return nil
	}
	return pem.EncodeToMemory(p)
}

// requests are the cases for a device that makes its own keys.
func (h *Hard) requests(t *testing.T) {
	_, parent, _ := strings.Cut(h.Domain, ".")
	many := []string{h.Domain}
	for i := range 19 {
		many = append(many, fmt.Sprintf("host-%02d.%s", i, h.Domain))
	}
	for _, c := range []struct {
		name   string
		wish   wish
		names  []string
		change func(certpush.Certificate) certpush.Certificate
	}{
		{"request for 20 names", either, many, nil},
		{"request with a wildcard", either, []string{h.Domain, "*." + parent}, nil},
		{"another request's certificate", refuse, []string{h.Domain}, AnotherRequest},
		{"no certificate", refuse, []string{h.Domain}, func(c certpush.Certificate) certpush.Certificate {
			c.CertPEM, c.ChainPEM = nil, nil
			return c
		}},
		{"half a certificate", refuse, []string{h.Domain}, func(c certpush.Certificate) certpush.Certificate {
			c.CertPEM = append(slices.Clone(c.CertPEM[:len(c.CertPEM)/2]), '\n')
			return c
		}},
	} {
		h.step(t, c.name, func(t *testing.T) string {
			var cert certpush.Certificate
			before := h.mark(t)
			ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
			defer cancel()
			d := h.device(t).(certpush.CSRDevice)
			host, _, _ := net.SplitHostPort(d.Address())
			csr, err := d.GenerateCSR(ctx, certpush.CSRRequest{CommonName: h.Domain, AlternativeNames: append(slices.Clone(c.names), host)})
			if err == nil {
				cert.ChainPEM = testcert.CSRCA()
				if cert.CertPEM, err = testcert.SignCSR(csr); err == nil {
					if c.change != nil {
						cert = c.change(cert)
					}
					err = d.ImportSigned(ctx, cert)
				}
			}
			if err != nil {
				h.tells(t, err)
				t.Log(h.kind("refused", err))
				h.still(t, before)
				return "refused, and the old one is still served"
			}
			if c.wish == refuse {
				t.Error("certpush said that it worked")
				return "said to work"
			}
			h.serves(t, cert)
			return "served"
		})
	}
	h.step(t, "request that is never answered, then a new one", func(t *testing.T) string {
		before := h.mark(t)
		d := h.device(t).(certpush.CSRDevice)
		host, _, _ := net.SplitHostPort(d.Address())
		ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
		defer cancel()
		if _, err := d.GenerateCSR(ctx, certpush.CSRRequest{CommonName: h.Domain, AlternativeNames: []string{h.Domain, host}}); err != nil {
			t.Fatal(h.kind("asking for a request", err))
		}
		h.still(t, before)
		h.install(t, true)
		return "the old one stays until the new one is imported"
	})
}

// repeat has the cases of several runs: again, many in a row, at the same
// time, and with a restart.
func (h *Hard) repeat(t *testing.T) {
	_, isCSR := h.device(t).(certpush.CSRDevice)
	// oneKind is set when renewals can't change the kind of key freely.
	oneKind := h.RSAOnly || h.StickyKeys
	if h.StickyKeys {
		h.step(t, "from ECDSA back to RSA", func(t *testing.T) string {
			ec := h.install(t, false)
			ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
			defer cancel()
			c, err := h.renew(ctx, h.device(t), true, nil)
			if err != nil {
				t.Fatal(h.kind("installing an RSA certificate", err))
			}
			if _, ok := h.within(t, c, h.soon()); ok {
				return "served at once: the setting for sticky keys isn't needed any more"
			}
			h.serves(t, ec)
			h.restart(t)
			h.serves(t, c)
			return "the ECDSA one stays until a restart, as known"
		})
	}
	if !isCSR {
		h.step(t, "the same certificate three times", func(t *testing.T) string {
			c := h.install(t, true)
			for range 2 {
				h.put(t, c, true)
			}
			return "served each time"
		})
		h.step(t, "back to an earlier certificate", func(t *testing.T) string {
			a := h.install(t, true)
			h.install(t, oneKind)
			h.put(t, a, true)
			return "the earlier one is served"
		})
	}
	h.step(t, fmt.Sprintf("%d renewals in a row", h.Renewals), func(t *testing.T) string {
		h.last = h.install(t, true)
		start, kept := h.count(t), h.kept(t)
		rsa, refused, open := true, 0, 0
		// Hardly a pause between them: a renewal can come while the last one's
		// restart is still going on. A failure then is fine, when the old
		// certificate or the new one goes on being served and a later
		// renewal works.
		quick := h.Real
		quick.Quiet = time.Nanosecond
		for i := range h.Renewals {
			// nginx reads a certificate again only when the time of its file
			// has changed, which has whole seconds:
			// https://mailman.nginx.org/pipermail/nginx-devel/2025-January/PB4CWKCIIDXCH5QCVOANJ4CB3LHSDADG.html
			time.Sleep(h.Pause)
			rsa = !rsa || oneKind
			before := h.last
			for try := range 2 {
				ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
				c, err := h.renew(ctx, h.device(t), rsa, nil)
				cancel()
				if err == nil {
					quick.serves(t, c)
					h.last = c
					kept = h.keeps(t, kept)
					break
				}
				kept = h.keeps(t, kept)
				got := h.now(t)
				isNew := len(c.CertPEM) > 0 && is(got, c)
				if !isNew && !is(got, before) {
					t.Errorf("renewal %d failed, and neither the old nor the new certificate is served", i+1)
				}
				if definite(err) && isNew {
					t.Errorf("renewal %d was reported as refused, but the new certificate is served", i+1)
				}
				if try > 0 {
					t.Fatal(h.kind(fmt.Sprintf("renewal %d failed twice", i+1), err))
				}
				t.Log(h.kind(fmt.Sprintf("renewal %d failed at the first try", i+1), err))
				if definite(err) {
					refused++
				} else {
					open++
				}
			}
		}
		h.serves(t, h.last)
		out := "each of them served with its chain in the end"
		if refused+open > 0 {
			out += fmt.Sprintf("; first tries that failed right after the renewal before: %d refused, %d with an open end", refused, open)
		}
		if h.Count == nil {
			return out
		}
		if end := h.count(t); end > start {
			t.Errorf("%d things of certpush are on the device, %d before the renewals: old ones stay behind", end, start)
		}
		return out + ", and nothing piles up"
	})
	for _, late := range []struct {
		name string
		part float64
	}{{"two runs at the same moment", 0}, {"a second run early in the first", 0.2}, {"a second run halfway through the first", 0.5}} {
		h.step(t, late.name, func(t *testing.T) string {
			out, _ := h.together(t, late.part)
			h.after(t)
			return out
		})
	}
	if h.Restart == nil {
		h.skip(NoWay, noReboot, "restart after two runs at the same moment", "restart after an install", "renewal right after a restart")
		return
	}
	h.step(t, "restart after two runs at the same moment", func(t *testing.T) string {
		// Nothing is installed between the two runs and the restart.
		out, may := h.together(t, 0)
		served := h.mark(t)
		h.restart(t)
		got := h.now(t)
		if !slices.ContainsFunc(may, got.Equal) {
			t.Error("after the restart a certificate is served that no run left there")
		}
		for _, c := range h.pair {
			if is(got, c) {
				h.serves(t, c) // with its own chain
			}
		}
		if got.Equal(served) {
			h.still(t, served)
			out += "; the same one is served after the restart"
		} else {
			out += "; after the restart the other one is served"
		}
		h.after(t)
		return out
	})
	h.step(t, "restart after an install", func(t *testing.T) string {
		c := h.install(t, true)
		h.restart(t)
		h.serves(t, c)
		return "still served"
	})
	if !oneKind && !isCSR {
		h.step(t, "restart after a change of key type", func(t *testing.T) string {
			c := h.install(t, false)
			h.restart(t)
			h.serves(t, c)
			return "still served"
		})
	}
	h.step(t, "renewal right after a restart", func(t *testing.T) string {
		h.restart(t)
		h.reachable(h.Wait)
		h.fresh = false // the case is about not waiting for it
		refused, out := h.ready(t)
		if refused > 0 {
			return fmt.Sprintf("served, once the device was ready for it: %d runs failed before", refused)
		}
		return out
	})
}

// ready installs a certificate on a device that has just started, trying
// again until it takes one.
func (h *Hard) ready(t *testing.T) (failed int, out string) {
	t.Helper()
	for end := time.Now().Add(h.Wait); ; failed++ {
		ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
		c, err := h.renew(ctx, h.device(t), true, nil)
		cancel()
		if err == nil {
			h.serves(t, c)
			return failed, "served"
		}
		if time.Now().After(end) {
			t.Fatal(h.kind(fmt.Sprintf("installing a certificate still fails %s after the restart", h.Wait), err))
		}
		time.Sleep(3 * h.Pause)
	}
}

func (h *Hard) restart(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
	defer cancel()
	h.fresh = true
	if err := h.Restart(ctx); err != nil {
		t.Fatal(h.kind("the restart itself didn't work", err))
	}
}

// put installs c, or a new certificate when c has none, and waits until it is
// served. The device may still be busy with the install before, so one try
// may fail; that is reported.
func (h *Hard) put(t *testing.T, c certpush.Certificate, rsa bool) certpush.Certificate {
	t.Helper()
	for try := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
		tried, err := c, error(nil)
		if len(c.CertPEM) == 0 {
			tried, err = h.renew(ctx, h.device(t), rsa, nil)
		} else {
			err = h.device(t).(certpush.Uploader).Install(ctx, c)
		}
		cancel()
		if err == nil {
			h.serves(t, tried)
			h.last = tried
			return tried
		}
		if try > 0 {
			t.Fatal(h.kind("installing a certificate", err))
		}
		t.Log(h.kind("an install failed at the first try", err))
		h.now(t)
		h.fresh = true
		h.settle(t)
	}
	return c
}

// install installs a new certificate.
func (h *Hard) install(t *testing.T, rsa bool) certpush.Certificate {
	t.Helper()
	return h.put(t, certpush.Certificate{}, rsa)
}

// settle waits after a restart until the device takes a login again, which
// can be a while after its web server is back.
func (h *Hard) settle(t *testing.T) {
	t.Helper()
	if !h.fresh {
		return
	}
	h.fresh = false
	d, ok := h.device(t).(certpush.LoginChecker)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), h.Wait)
	defer cancel()
	for d.CheckLogin(ctx) != nil && ctx.Err() == nil {
		time.Sleep(h.Pause)
	}
}

func (h *Hard) count(t *testing.T) int {
	t.Helper()
	if h.Count == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
	defer cancel()
	n, err := h.Count(ctx)
	if err != nil {
		t.Fatal(h.kind("counting what certpush left", err))
	}
	return n
}

// kept is Kept in a fixed order.
func (h *Hard) kept(t *testing.T) []string {
	t.Helper()
	if h.Kept == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
	defer cancel()
	list, err := h.Kept(ctx)
	if err != nil {
		t.Fatal(h.kind("listing what certpush should leave on the device", err))
	}
	if len(list) == 0 {
		t.Fatal("the list of what certpush should leave on the device is empty")
	}
	slices.Sort(list)
	return list
}

// keeps checks that everything that was there still is, and returns the new
// list.
func (h *Hard) keeps(t *testing.T, before []string) []string {
	t.Helper()
	now := h.kept(t)
	left := slices.Clone(now)
	gone := 0
	for _, s := range before {
		if i := slices.Index(left, s); i >= 0 {
			left = slices.Delete(left, i, i+1) // the same thing can be there twice
		} else {
			gone++
		}
	}
	if gone > 0 {
		t.Errorf("%d of %d things that certpush should leave on the device are gone", gone, len(before))
	}
	return now
}

// prepare makes what a run needs beforehand, so that the run itself is only
// what goes on between certpush and the device.
func (h *Hard) prepare(t *testing.T, d certpush.Device) func(context.Context) (certpush.Certificate, error) {
	t.Helper()
	if _, isCSR := d.(certpush.CSRDevice); isCSR {
		return func(ctx context.Context) (certpush.Certificate, error) { return h.renew(ctx, d, true, nil) }
	}
	c, err := h.issue(true)
	if err != nil {
		t.Fatal(h.kind("making a certificate", err))
	}
	return func(ctx context.Context) (certpush.Certificate, error) {
		return c, d.(certpush.Uploader).Install(ctx, c)
	}
}

// together starts a run, and another when a part of the first is done, each
// with its own certificate. Either may be refused, but one that says it
// worked and wasn't overtaken must be served, and never a mix of the two. may
// are the certificates that can be served after it.
func (h *Hard) together(t *testing.T, part float64) (out string, may []*x509.Certificate) {
	for range 3 {
		var overlap bool
		out, may, overlap = h.compete(t, time.Duration(float64(h.ran)*part))
		if overlap || t.Failed() {
			return out, may
		}
	}
	return notTried + "the first run was always over before the second began", may
}

// compete is one try of together, and says whether the runs overlapped.
func (h *Hard) compete(t *testing.T, after time.Duration) (out string, may []*x509.Certificate, overlap bool) {
	before := h.mark(t)
	var runs [2]struct {
		c          certpush.Certificate
		err        error
		start, end time.Time
	}
	begin, done := make(chan struct{}), make(chan struct{})
	for i := range runs {
		run := h.prepare(t, h.device(t))
		go func() {
			defer func() { done <- struct{}{} }()
			<-begin
			if i == 1 {
				time.Sleep(after)
			}
			ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
			defer cancel()
			runs[i].start = time.Now()
			runs[i].c, runs[i].err = run(ctx)
			runs[i].end = time.Now()
		}()
	}
	close(begin)
	<-done
	<-done
	h.ran = runs[0].end.Sub(runs[0].start) // for the next try
	h.pair = [2]certpush.Certificate{runs[0].c, runs[1].c}
	overlap = runs[0].start.Before(runs[1].end) && runs[1].start.Before(runs[0].end)
	var good []certpush.Certificate
	for _, r := range runs {
		if r.err == nil {
			good = append(good, r.c)
		}
	}
	chain := h.outcome(t, good...)
	got := chain[0]
	served := -1
	for i, r := range runs {
		if len(r.c.CertPEM) > 0 && is(got, r.c) {
			served = i
		}
		if r.err != nil {
			h.tells(t, r.err, r.c.KeyPEM)
			t.Log(h.kind(fmt.Sprintf("run %d failed", i+1), r.err))
		}
		if leaf, err := certpush.LeafFromPEM(r.c.CertPEM); err == nil && (r.err == nil || !definite(r.err)) {
			may = append(may, leaf)
		}
	}
	if len(good) == 0 {
		may = append(may, before)
	}
	worked := func(i int) bool { return runs[i].err == nil }
	switch {
	case !worked(0) && !worked(1):
		if served < 0 && !got.Equal(before) {
			t.Error("neither the old certificate nor one of the two is served")
		}
		if got.Equal(before) {
			h.unchanged(t, chain)
		}
		out = "both runs failed, and the old one is served"
		if served >= 0 {
			out = "both runs failed, although one certificate is served"
			if definite(runs[served].err) {
				t.Error("the certificate of a run that was reported as refused is served")
			}
		}
	case served < 0:
		what := "another one is"
		if got.Equal(before) {
			what = "the old one still is"
		}
		t.Error("a run said that it worked, but neither certificate is served:", what)
	case !worked(served) && !definite(runs[served].err):
		out = "one run worked, the other ended open after it and is served"
	case !worked(served):
		t.Error("the certificate of the run that failed is served, not the one of the run that worked")
	case worked(0) && worked(1):
		out = "both runs worked, and one certificate is served"
	default:
		out = "one run worked and is served, the other failed"
	}
	if served >= 0 {
		h.chained(t, chain, runs[served].c)
	}
	return out, may, overlap
}

// definite says whether err reports for certain that the change didn't take
// effect: the contract of certpush.ErrOutcomeUnknown, as the renewal flow
// reads it.
func definite(err error) bool {
	var refusal interface{ DeviceRefused() }
	var missing *ssh.ExitMissingError
	var status interface{ HTTPStatus() int }
	var n net.Error
	switch {
	case errors.Is(err, certpush.ErrOutcomeUnknown), errors.Is(err, certpush.ErrInstallCleanupIncomplete):
		return false
	case errors.As(err, &refusal):
		return true
	case errors.As(err, &status) && status.HTTPStatus() >= 502 && status.HTTPStatus() <= 504,
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		httpx.ConnectionDropped(err), errors.As(err, &missing), errors.As(err, &n) && n.Timeout():
		return false
	}
	return true
}

// after checks that the next run works, with the operator's step first when
// it asks for one. It says whether that was needed.
func (h *Hard) after(t *testing.T) (recovered bool) {
	t.Helper()
	h.settle(t)
	ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
	defer cancel()
	c, err := h.renew(ctx, h.device(t), true, nil)
	if err != nil && h.Recover != nil && (h.AsksRecovery == nil || h.AsksRecovery(err)) {
		recovered = true
		if rerr := h.Recover(ctx); rerr != nil {
			t.Fatal(h.kind("the recovery that certpush asks for didn't work", rerr))
		}
		c, err = h.renew(ctx, h.device(t), true, nil)
	}
	if err != nil {
		t.Log(h.kind("the next run failed at the first try", err))
		h.fresh = true
		h.settle(t)
		if c, err = h.renew(ctx, h.device(t), true, nil); err != nil {
			t.Fatal(h.kind("the next run fails", err))
		}
	}
	h.serves(t, c)
	h.last = c
	return recovered
}

// connection breaks the connection to the device all over a run.
func (h *Hard) connection(t *testing.T) {
	const silent, reboot = "device goes silent", "connection lost, then a restart"
	losses := []cutKind{cutRequest, cutHalf, cutAnswer}
	cancelled := "run cancelled at a step"
	names := []string{cancelled, silent, reboot}
	for _, how := range losses {
		names = append(names, "connection lost "+string(how))
	}
	var rs *relays
	if !t.Run("relay", func(t *testing.T) {
		var err error
		if rs, err = h.relayed(os.Environ()); err != nil {
			t.Fatal(h.kind("starting the relay", err))
		}
		if len(rs.list) != 1 {
			t.Errorf("%d management addresses found in the settings, want 1", len(rs.list))
		}
	}) {
		if rs != nil {
			rs.close()
		}
		h.skip(NotRun, "the relay didn't start", names...)
		return
	}
	defer rs.close()
	relay := rs.list[0]

	// run does one run through the relay.
	run := func(t *testing.T, p cut, limit time.Duration) (c certpush.Certificate, saw passed, err error) {
		var buildErr error
		t.Run("run", func(t *testing.T) { // the settings are back after it
			for k, v := range rs.env {
				t.Setenv(k, v)
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			if p.how == cutCall {
				p.fire = cancel
			}
			var d certpush.Device
			if d, buildErr = h.Build(); buildErr != nil {
				return
			}
			do := h.prepare(t, d)
			relay.arm(p)
			// A provider that doesn't heed its context could wait for ever.
			// Closing the relay's connections ends that wait.
			end := make(chan passed, 1)
			stuck := time.AfterFunc(limit+h.Grace, func() {
				t.Error("the run went on long after its time was up")
				end <- relay.disarm()
			})
			c, err = do(ctx)
			ended := ctx.Err() // before anything here can cancel it
			if stuck.Stop() {
				end <- relay.disarm()
			}
			saw = <-end
			if p.how == cutCall && ended != context.Canceled {
				saw.broke = false // the run was over first, or its time was
			}
		})
		if buildErr != nil {
			t.Fatal(h.kind("setting up the device behind the relay", buildErr))
		}
		return c, saw, err
	}

	turns := 0
	h.step(t, "through a relay", func(t *testing.T) string {
		c, saw, err := run(t, cut{}, h.Timeout)
		if err != nil {
			t.Fatal(h.kind("a run through the relay", err))
		}
		h.serves(t, c)
		if saw.turns == 0 {
			t.Error("the run went past the relay, so no connection can be broken")
			return "went past the relay"
		}
		turns = saw.turns
		return fmt.Sprintf("served; a run takes %d turns", turns)
	})
	if turns == 0 {
		h.skip(NotRun, "no run went through the relay", names...)
		return
	}

	const (
		notReached = "didn't get to the break"
		notLost    = "got to it, but lost nothing"
		through    = "got over it, new one served"
		oldServed  = "failed, old one served"
		newServed  = "failed with an open end, new one served"
		otherEnd   = "failed without naming the cancel"
	)
	// one breaks a run and looks at what is left.
	recoveries := 0
	one := func(t *testing.T, p cut) (how string) {
		before := h.glance(t)
		limit := h.CutTimeout
		if p.how == cutStall {
			limit = min(limit, h.ran+15*time.Second) // the run has to get to its turn first
		}
		c, saw, err := run(t, p, limit)
		var good []certpush.Certificate
		if err != nil {
			h.tells(t, err, c.KeyPEM)
		} else {
			good = append(good, c)
		}
		chain := h.outcome(t, good...)
		got := chain[0]
		isNew := len(c.CertPEM) > 0 && is(got, c)
		// One look before can still have found a worker that serves an earlier one.
		isLast := is(got, h.last)
		switch {
		case !isNew && !got.Equal(before) && !isLast:
			t.Errorf("turn %d, %s: neither the old nor the new certificate is served", p.turn, p.how)
		case err == nil && !isNew:
			t.Errorf("turn %d, %s: the run said that it worked, but the old certificate is served", p.turn, p.how)
		case err != nil && isNew && definite(err):
			t.Errorf("turn %d, %s: %s", p.turn, p.how, h.kind("the run was reported as refused, but the new certificate is served", err))
		case !saw.reached:
			how = notReached
		case !saw.broke:
			how = notLost
		case err == nil:
			how = through
		case p.how == cutCall && !errors.Is(err, context.Canceled):
			how = otherEnd
		case isNew:
			how = newServed
		default:
			how = oldServed
		}
		// The chain is judged by the same look: the device may still be busy.
		switch {
		case isNew:
			h.chained(t, chain, c)
		case isLast:
			h.chained(t, chain, h.last)
		case got.Equal(before):
			h.unchanged(t, chain)
		}
		if how == otherEnd && saw.gone {
			t.Logf("turn %d, %s: the device closed the connection itself", p.turn, p.how)
		}
		t.Logf("turn %d, %s: %s", p.turn, p.how, how)
		if h.after(t) {
			recoveries++
			t.Logf("turn %d, %s: the next run needed the recovery that certpush asks for", p.turn, p.how)
		}
		return how
	}
	many := func(name string, plans []cut) {
		h.step(t, name, func(t *testing.T) string {
			seen := map[string]int{}
			recoveries = 0
			ran := 0
			for _, p := range plans {
				if h.late() {
					break
				}
				ran++
				if how := one(t, p); how != "" {
					seen[how]++
				}
			}
			var parts []string
			for _, k := range []string{oldServed, newServed, otherEnd, through, notLost, notReached} {
				if seen[k] > 0 {
					parts = append(parts, fmt.Sprintf("%d %s", seen[k], k))
				}
			}
			ended := seen[oldServed] + seen[newServed]
			switch {
			case seen[notReached]+seen[notLost] == ran:
				t.Error("no run was broken, so nothing was tried")
			case plans[0].how == cutCall && ended == 0 && seen[otherEnd] == 0:
				t.Error("no run ended at its cancel")
			}
			out := strings.Join(parts, "; ")
			if recoveries > 0 {
				out += fmt.Sprintf("; %d needed the recovery that certpush asks for", recoveries)
			}
			if plans[0].how == cutCall && ended == 0 && !t.Failed() {
				return cantTell + "no error named the cancel, so nothing shows that it ended a run: " + out
			}
			if ran < len(plans) && !t.Failed() {
				return fmt.Sprintf("%sout of time after %d of %d: %s", notTried, ran, len(plans), out)
			}
			return fmt.Sprintf("tried %d: %s", ran, out)
		})
	}
	for i, how := range losses {
		var plans []cut
		for j, turn := range spread(turns, max(h.Cuts/3, 1)) {
			// Half of the breaks end at once, and the others last a while.
			away := time.Duration(0)
			if (i+j)%2 == 1 {
				away = h.Away
			}
			plans = append(plans, cut{turn: turn, how: how, away: away})
		}
		many("connection lost "+string(how), plans)
	}
	var plans []cut
	for _, turn := range spread(turns, h.Cancels) {
		plans = append(plans, cut{turn: turn, how: cutCall})
	}
	many(cancelled, plans)
	many(silent, []cut{{turn: max(turns/2, 1), how: cutStall}, {turn: turns, how: cutStall}})
	if h.Restart == nil {
		h.skip(NoWay, noReboot, reboot)
		return
	}
	h.step(t, reboot, func(t *testing.T) string {
		broke := 0
		var seen []string
		for _, turn := range slices.Compact([]int{max(turns*2/3, 1), max(turns-1, 1)}) {
			before := h.mark(t)
			c, saw, err := run(t, cut{turn: turn, how: cutAnswer}, h.CutTimeout)
			if saw.broke {
				broke++
			}
			if err != nil {
				h.tells(t, err, c.KeyPEM)
			}
			h.restart(t)
			if !h.reachable(h.Wait) {
				t.Fatalf("turn %d: after the restart nothing is served", turn)
			}
			got := h.now(t)
			isNew := len(c.CertPEM) > 0 && is(got, c)
			switch {
			case isNew && err != nil && definite(err):
				t.Errorf("turn %d: the run was reported as refused, but the new certificate is served after the restart", turn)
			case isNew:
				h.serves(t, c) // with its own chain
				seen = append(seen, "the new one")
			case !got.Equal(before):
				t.Errorf("turn %d: neither the old nor the new certificate is served after the restart", turn)
			case err == nil:
				t.Errorf("turn %d: the run said that it worked, but the old certificate is served after the restart", turn)
			default:
				h.still(t, before)
				seen = append(seen, "the old one")
			}
			h.after(t)
		}
		if broke == 0 {
			t.Error("no run was broken, so nothing was tried")
		}
		return "served after the restart: " + strings.Join(seen, ", then ")
	})
}

// settings runs with one wrong setting at a time.
func (h *Hard) settings(t *testing.T) {
	for _, s := range h.Settings {
		h.step(t, s.Name, func(t *testing.T) string {
			var last certpush.Certificate
			if s.Restart && h.Restart != nil {
				last = h.install(t, true)
			}
			before := h.mark(t)
			var c certpush.Certificate
			var buildErr, err error
			t.Run("run", func(t *testing.T) { // the settings are back after it
				for k, v := range s.Env {
					t.Setenv(k, v)
				}
				var d certpush.Device
				if d, buildErr = h.Build(); buildErr != nil {
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), h.Timeout)
				defer cancel()
				c, err = h.renew(ctx, d, true, nil)
			})
			out := "refused"
			switch {
			case buildErr != nil:
				err = buildErr
				out = "certpush refused the setting itself, so the device never saw it"
			case err == nil:
				t.Error("the run said that it worked")
				out = "said to work"
			case s.Login && loginRefused(err):
				out = "the login was refused"
			case s.Login:
				out = cantTell + "the run failed, but its error doesn't say that the login was refused"
			}
			if err != nil {
				t.Log(h.kind("refused", err))
				h.tells(t, err, c.KeyPEM)
				for k, v := range s.Env {
					if secretSetting.MatchString(k) && len(v) > 3 && strings.Contains(err.Error(), v) {
						t.Error("the error tells the secret that was used")
					}
				}
			}
			h.still(t, before)
			out += "; the old one is still served"
			if s.Restart && h.Restart != nil {
				h.restart(t)
				h.serves(t, last)
				out += ", also after a restart"
			}
			return out
		})
	}
	h.step(t, "right settings after the wrong ones", func(t *testing.T) string {
		h.after(t)
		return "served"
	})
}

// tells fails the test when an error has a secret in it.
func (h *Hard) tells(t *testing.T, err error, keys ...[]byte) {
	t.Helper()
	report(t, "the error", err.Error(), secretSettings(os.Environ()), keys)
}

var (
	loginName = regexp.MustCompile(`^CERTPUSH_[A-Z0-9_]+_(USERNAME|USER|EMAIL|TOKEN_ID)$`)
	hostName  = regexp.MustCompile(`^CERTPUSH_[A-Z0-9_]+_(URL|HOST)$`)
)

// ours returns the provider settings in env: certpush's own, without the
// test's.
func ours(env []string) map[string]string {
	out := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "CERTPUSH_") && !strings.HasPrefix(k, "CERTPUSH_E2E_") && v != "" {
			out[k] = v
		}
	}
	return out
}

// WrongSettings returns the settings in env, each made wrong on its own: every
// secret, user name and address. For SSH there is another host key, another
// login key and a reload command that fails, in files made in dir.
func WrongSettings(env []string, dir string) ([]Setting, error) {
	var out []Setting
	all := ours(env)
	var names []string
	for k := range all {
		names = append(names, k)
	}
	slices.Sort(names)
	short := func(k string) string {
		_, s, _ := strings.Cut(strings.TrimPrefix(k, "CERTPUSH_"), "_")
		return strings.ToLower(strings.ReplaceAll(s, "_", " "))
	}
	// A device can count wrong logins and lock everyone out, so there is
	// one wrong login of each kind and no more.
	for _, k := range names {
		v := all[k]
		switch {
		case strings.HasSuffix(k, "_INSECURE_HOST_KEY"):
		case strings.HasSuffix(k, "_KEY_FILE"):
			f := dir + "/other-login-key"
			_, _, key := testcert.Make(testcert.Shape{Names: []string{Domain}})
			if err := os.WriteFile(f, key, 0o600); err != nil {
				return nil, err
			}
			out = append(out, Setting{Name: "another login key", Env: map[string]string{k: f}, Login: true})
		case strings.HasSuffix(k, "_KNOWN_HOSTS"):
			f := dir + "/other-known-hosts"
			if err := os.WriteFile(f, nil, 0o600); err != nil {
				return nil, err
			}
			out = append(out, Setting{Name: "unknown host key", Env: map[string]string{k: f}})
		case secretSetting.MatchString(k):
			out = append(out, Setting{Name: "wrong " + short(k), Env: map[string]string{k: wrong(v)}, Login: true})
		case loginName.MatchString(k):
			out = append(out, Setting{Name: "wrong " + short(k), Env: map[string]string{k: "certpush-nobody" + afterAt(v)}, Login: true})
		case hostName.MatchString(k):
			closed, err := closedPort()
			if err != nil {
				return nil, err
			}
			moved, _, err := move(k, v, func(string) (string, error) { return closed, nil })
			if err != nil {
				return nil, err
			}
			out = append(out, Setting{Name: "nothing listens at the address", Env: map[string]string{k: moved}})
		}
	}
	return out, nil
}

// wrong changes the last character that isn't punctuation, so that the
// value keeps its form.
func wrong(v string) string {
	b := []byte(v)
	for i := len(b) - 1; i >= 0; i-- {
		c := b[i]
		switch {
		case c == 'a' || c == 'A' || c == '0':
			b[i]++
			return string(b)
		case c >= 'b' && c <= 'z':
			b[i] = 'a'
			return string(b)
		case c >= 'B' && c <= 'Z':
			b[i] = 'A'
			return string(b)
		case c >= '1' && c <= '9':
			b[i] = '0'
			return string(b)
		}
	}
	return v + "x"
}

// afterAt keeps the part of a user name from its @, such as a realm.
func afterAt(v string) string {
	if i := strings.Index(v, "@"); i >= 0 {
		return v[i:]
	}
	return ""
}

func closedPort() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer ln.Close()
	return ln.Addr().String(), nil
}

// move returns the address setting k=v with another port, that of the
// address to returns for the one in v. The host stays, since certificates
// and host keys are checked against it.
func move(k, v string, to func(target string) (string, error)) (moved, port string, err error) {
	if strings.HasSuffix(k, "_URL") {
		u, err := url.Parse(v)
		if err != nil {
			return "", "", err
		}
		p := u.Port()
		if p == "" {
			p = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
		addr, err := to(net.JoinHostPort(u.Hostname(), p))
		if err != nil {
			return "", "", err
		}
		_, port, _ = net.SplitHostPort(addr)
		u.Host = net.JoinHostPort(u.Hostname(), port)
		return u.String(), port, nil
	}
	host, p, err := net.SplitHostPort(v)
	if err != nil {
		host, p = v, "22"
	}
	// Some providers have the port in a setting of its own.
	portKey := strings.TrimSuffix(k, "_HOST") + "_PORT"
	own := os.Getenv(portKey)
	if own != "" {
		p = own
	}
	addr, err := to(net.JoinHostPort(host, p))
	if err != nil {
		return "", "", err
	}
	_, port, _ = net.SplitHostPort(addr)
	return net.JoinHostPort(host, port), port, nil
}

// relays are the relays for a device, and the settings that lead through
// them.
type relays struct {
	env   map[string]string
	list  []*cutter
	files []string
}

func (r *relays) close() {
	for _, c := range r.list {
		c.close()
	}
	for _, f := range r.files {
		os.Remove(f)
	}
}

// relayed starts a relay for each management address in env.
func (h *Hard) relayed(env []string) (_ *relays, err error) {
	out := &relays{env: map[string]string{}}
	defer func() {
		if err != nil {
			out.close()
		}
	}()
	all := ours(env)
	for k, v := range all {
		if !hostName.MatchString(k) {
			continue
		}
		moved, port, err := move(k, v, func(target string) (string, error) {
			at, err := loopback(target)
			if err != nil {
				return "", err
			}
			c, err := newCutter(at, h.RelayPort)
			if err != nil {
				return "", err
			}
			out.list = append(out.list, c)
			return c.addr(), nil
		})
		if err != nil {
			return nil, err
		}
		prefix := strings.TrimSuffix(k, "_HOST")
		if prefix == k { // an URL
			out.env[k] = moved
			continue
		}
		if all[prefix+"_PORT"] != "" {
			out.env[prefix+"_PORT"] = port
		} else {
			out.env[k] = moved
		}
		if f := all[prefix+"_KNOWN_HOSTS"]; f != "" {
			copied, err := knownAt(f, port)
			if copied != "" {
				out.files = append(out.files, copied)
			}
			if err != nil {
				return nil, err
			}
			out.env[prefix+"_KNOWN_HOSTS"] = copied
		}
	}
	return out, nil
}

// loopback returns target with its host as an address of this machine's
// loopback, so that the relay can never lead anywhere else, whatever the name
// means later. It fails when the name means any other address as well.
func loopback(target string) (string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", err
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 || slices.ContainsFunc(ips, func(ip net.IP) bool { return !ip.IsLoopback() }) {
		return "", errors.New("the relay works only for a device on this machine's loopback address")
	}
	slices.SortStableFunc(ips, func(a, b net.IP) int { return cmp.Compare(len(b.To4()), len(a.To4())) }) // IPv4 first
	for _, ip := range ips {
		at := net.JoinHostPort(ip.String(), port)
		if c, err := net.DialTimeout("tcp", at, time.Second); err == nil {
			c.Close()
			return at, nil
		}
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}

// knownAt copies a known_hosts file, with each host also known at
// 127.0.0.1 and the given port.
func knownAt(file, port string) (string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", err
	}
	out := b
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) >= 3 && !strings.HasPrefix(f[0], "#") && !strings.HasPrefix(f[0], "@") {
			out = append(out, []byte("\n[127.0.0.1]:"+port+" "+f[1]+" "+f[2]+"\n")...)
		}
	}
	f, err := os.CreateTemp("", "certpush-known-hosts-")
	if err != nil {
		return "", err
	}
	_, err = f.Write(out)
	return f.Name(), errors.Join(err, f.Close())
}
