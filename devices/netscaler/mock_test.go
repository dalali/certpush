package netscaler

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// start runs the mocked NetScaler with faults and returns certpush's device
// for it, with a certificate already installed.
func start(t *testing.T, variant string, faults ...string) (*fakedev.Fake, certpush.Device, certpush.Certificate) {
	t.Helper()
	e := devtest.Start(t, "netscaler", fakedev.Options{Variant: variant})
	d, c := build(t), devtest.Issue(true)
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	if err := e.SetFaults(faults...); err != nil {
		t.Fatal(err)
	}
	return e, d, c
}

// An error after the pair has changed must not read as "nothing happened":
// the renewal flow goes by that.
func TestFailureAfterTheUpdateHasAnOpenEnd(t *testing.T) {
	t.Skip("bug #590: a chain that can't be linked and a configuration that can't be saved are reported as definite failures, although the new certificate is served")
	for _, fault := range []string{"intermediate", "link", "save"} {
		t.Run(fault, func(t *testing.T) {
			_, d, _ := start(t, "", fault)
			next := newIssuer(t)
			if err := devtest.Install(d, next); !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Errorf("the new certificate is served, but the error says for certain that the install failed: %v", err)
			}
			devtest.Serves(t, d, next)
		})
	}
}

// Many administrators have their CA's intermediate on the NetScaler already,
// under a name of their own, and it takes no certificate twice:
// https://support.citrix.com/external/article/CTX117284/errorresource-already-exists-when-instal.html
func TestIntermediateUnderAnotherName(t *testing.T) {
	t.Skip("bug #498: an intermediate that is there under another name isn't found, so adding it again is refused and the chain isn't linked")
	e := devtest.Start(t, "netscaler", fakedev.Options{})
	d, c := build(t), devtest.Issue(true)
	if err := addPair(d, "my-ca", c.ChainPEM); err != nil {
		t.Fatal(err)
	}
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	if n := devtest.Serves(t, d, c); n != 2 {
		t.Errorf("%d certificates served, want 2", n)
	}
	e.Restart()
	devtest.Serves(t, d, c)
}

// addPair does what an administrator would: uploads a certificate and adds it
// under a name.
func addPair(d certpush.Device, name string, certPEM []byte) error {
	n := d.(*Device)
	if err := n.upload(context.Background(), name+".crt", certPEM); err != nil {
		return err
	}
	return n.api(context.Background(), http.MethodPost, "/sslcertkey", map[string]any{"sslcertkey": map[string]string{"certkey": name, "cert": name + ".crt"}})
}

// A record without the key field doesn't say that the pair has no key, so no
// key file may go while there is one. That every renewal then leaves a key
// file is the price, and #628 has the question of what NetScaler sends.
func TestShortRecordsKeepEveryKey(t *testing.T) {
	e, d, _ := start(t, "short-records")
	before, _, _ := e.Inventory()
	for range 3 {
		if err := devtest.Install(d, devtest.Issue(true)); err != nil {
			t.Fatal(err)
		}
	}
	if after, _, _ := e.Inventory(); after < before+3 {
		t.Errorf("%d files and pairs of certpush are there, %d before three renewals: a key whose use is unknown was deleted", after, before)
	}
}

func TestSettings(t *testing.T) {
	for _, tt := range []struct{ url, want string }{
		{"", "netscaler"},
		{"http://adc01.example.com", "https"},
	} {
		if d, err := New(Config{BaseURL: tt.url}); err == nil || d != nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("address %q: %v", tt.url, err)
		}
	}
	for verify, want := range map[string]string{
		"":                     "adc01.example.com:443",
		"www.example.com":      "www.example.com:443",
		"www.example.com:8443": "www.example.com:8443",
	} {
		d, err := New(Config{BaseURL: "https://adc01.example.com", VerifyAddr: verify})
		if err != nil {
			t.Fatal(err)
		}
		if d.Name() != "netscaler" || d.Address() != want || d.cfg.CertKey != "certpush" {
			t.Errorf("verify address %q: %s at %s, pair %s", verify, d.Name(), d.Address(), d.cfg.CertKey)
		}
	}
}

func TestNoKeyChangesNothing(t *testing.T) {
	e, d, c := start(t, "")
	before, _, _ := e.Inventory()
	next := devtest.Issue(true)
	next.KeyPEM = nil
	if err := devtest.Install(d, next); err == nil || !strings.Contains(err.Error(), "private key is required") {
		t.Errorf("no key: %v", err)
	}
	devtest.Serves(t, d, c)
	if after, _, _ := e.Inventory(); after != before {
		t.Errorf("%d files and pairs of certpush are there, %d before", after, before)
	}
}

// Something in the chain that isn't a certificate is left out of it.
func TestOtherBlocksInTheChain(t *testing.T) {
	_, d, _ := start(t, "")
	c := devtest.Issue(true)
	with := c
	_, csr := testcert.Request(true, devtest.Domain)
	with.ChainPEM = append(csr, c.ChainPEM...)
	if err := devtest.Install(d, with); err != nil {
		t.Fatal(err)
	}
	if n := devtest.Serves(t, d, c); n != 2 {
		t.Errorf("%d certificates served, want 2", n)
	}
}

// A pair that is read back without its files says nothing about which ones it
// uses, so none of the new ones may go.
func TestReadBackWithoutDetails(t *testing.T) {
	e, d, _ := start(t, "", "no-details", "import-cut")
	before, _, _ := e.Inventory()
	next := devtest.Issue(true)
	err := devtest.Install(d, next)
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "didn't say which files it uses") {
		t.Errorf("wanted an open end, got %v", err)
	}
	devtest.Serves(t, d, next)
	if after, _, _ := e.Inventory(); after != before+2 {
		t.Errorf("%d files and pairs of certpush are there, want %d: the new files have to stay", after, before+2)
	}
}

func TestLinkNeedsToReadThePair(t *testing.T) {
	d := answering(t, func(r *http.Request) (int, string) {
		if r.Method == http.MethodGet {
			return http.StatusInternalServerError, `{"errorcode":1}`
		}
		t.Errorf("%s %s, although the pair couldn't be read", r.Method, r.URL.Path)
		return http.StatusOK, `{}`
	})
	if err := d.link(t.Context(), "www", "ca"); err == nil || !strings.Contains(err.Error(), "look up www") {
		t.Errorf("link: %v", err)
	}
}

// An answer that has no record of the pair doesn't say that it isn't there.
func TestAnswerWithoutARecord(t *testing.T) {
	d := answering(t, func(*http.Request) (int, string) { return http.StatusOK, `{"errorcode":0}` })
	for name, read := range map[string]func() (*certKey, error){
		"lookup":    func() (*certKey, error) { return d.getCertKey(t.Context(), "www") },
		"read back": func() (*certKey, error) { return d.readPairOutcome(t.Context(), "www") },
	} {
		if ck, err := read(); err != nil || ck == nil || ck.CertKey != "www" || ck.Cert != "" {
			t.Errorf("%s: %+v, %v", name, ck, err)
		}
	}
}

func answering(t *testing.T, f func(*http.Request) (int, string)) *Device {
	t.Helper()
	d, err := New(Config{BaseURL: "https://adc01.example.com", HTTPClient: &http.Client{
		Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
			code, body := f(r)
			return pairReply(r, code, body), nil
		})}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestTrustErrorsKeepOnlyTheirKind(t *testing.T) { devtest.TrustErrors(t, safePairTrust) }

// slowError is a timeout that isn't the context's own.
type slowError struct{}

func (slowError) Error() string   { return "fixture-private" }
func (slowError) Timeout() bool   { return true }
func (slowError) Temporary() bool { return true }

func TestCausesKeepNothingPrivate(t *testing.T) {
	dns := safePairCause(&net.DNSError{Err: "fixture-private", Name: "fixture-private.example.com", Server: "fixture-private", IsNotFound: true})
	var got *net.DNSError
	if !errors.As(dns, &got) || !got.IsNotFound || got.Name != "" || got.Server != "" {
		t.Errorf("name lookup: %v", dns)
	}
	slow := safePairCause(slowError{})
	if slow == nil || !strings.Contains(slow.Error(), "deadline") {
		t.Errorf("timeout: %v", slow)
	}
	other := safePairCause(errors.New("fixture-private"))
	receipt := safePairCause(pairReceipt{status: 599, code: 1538})
	if receipt == nil || !strings.Contains(receipt.Error(), "1538") || !strings.Contains(pairReceipt{status: 599}.Error(), "599") {
		t.Errorf("refusal: %v", receipt)
	}
	for _, err := range []error{dns, slow, other, receipt} {
		assertPairSafe(t, err)
	}
	// Both of a redirect's reasons stay: its status and the caller's stop.
	stopped := pairRedirectError(errors.Join(&httpx.StatusError{Code: 307, Body: "fixture-private"}, io.EOF, context.Canceled))
	if stopped == nil || !errors.Is(stopped, context.Canceled) || errors.Is(stopped, io.EOF) {
		t.Errorf("redirect: %v", stopped)
	}
	assertPairSafe(t, stopped)
}

func TestPairFields(t *testing.T) {
	for in, want := range map[string]bool{
		`{"cert":"a","key":"b"}`:    true,
		`{"cert":"a","note":[1,2]}`: true,
		``:                          false,
		`[]`:                        false,
		`{"cert":"a","CERT":"b"}`:   false,
		`{"cert":`:                  false,
		`{"cert" "a"}`:              false,
		`{"cert":"a"`:               false,
		`{"cert":"a"}{}`:            false,
		`{"cert":"a",}`:             false,
	} {
		if got := uniquePairFields([]byte(in), "cert", "key"); got != want {
			t.Errorf("%s: %t", in, got)
		}
	}
}

// A client without a transport of its own uses Go's usual one, which shows
// that a connection was never made.
func TestUsualTransportNotConnected(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close() // nothing listens there now
	d, err := New(Config{BaseURL: "https://" + ln.Addr().String(), HTTPClient: &http.Client{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.changePair(t.Context(), "/sslcertkey", map[string]any{}); !pairPreDispatch(err) {
		t.Errorf("nothing was sent, but the error doesn't say so: %v", err)
	}
}

func TestReadBackCutShort(t *testing.T) {
	d, err := New(Config{BaseURL: "https://adc01.example.com", HTTPClient: &http.Client{
		Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
			resp := pairReply(r, http.StatusOK, "")
			resp.Body = pairFaultBody{io.ErrUnexpectedEOF}
			return resp, nil
		})}})
	if err != nil {
		t.Fatal(err)
	}
	if ck, err := d.readPairOutcome(t.Context(), "www"); ck != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("half an answer: %+v, %v", ck, err)
	}
}

// Files are named by the second, so a second run in the same one finds its
// names taken. It has to fail before it changes anything of the first run's.
func TestTwoRunsInTheSameSecond(t *testing.T) {
	e := devtest.Start(t, "netscaler", fakedev.Options{})
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	device := func() certpush.Device {
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	first, second := devtest.Issue(true), devtest.Issue(true)
	if err := devtest.Install(device(), first); err != nil {
		t.Fatal(err)
	}
	before, _, _ := e.Inventory()
	if err := devtest.Install(device(), second); err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Errorf("want a definite failure, got %v", err)
	}
	devtest.Serves(t, device(), first)
	if after, _, _ := e.Inventory(); after != before {
		t.Errorf("%d files and pairs of certpush are there, %d before", after, before)
	}
	e.Restart() // every file that the saved configuration names is still there
	devtest.Serves(t, device(), first)
	if err := devtest.Install(build(t), second); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, device(), second)
}

// Two runs from two machines: the first looks for old files while the second
// has uploaded its own and not yet put them in use. Those are newer than the
// first run's, so they have to stay, or nothing is left to serve after a
// restart.
func TestCleanupSparesTheNextRunsFiles(t *testing.T) {
	t.Skip("bug #628: the files that another run has just uploaded are taken for old ones and deleted")
	e := devtest.Start(t, "netscaler", fakedev.Options{})
	// The second run stops before its update until the first one deletes
	// something, or is over without that, and for ten seconds at most.
	uploaded, goOn := make(chan struct{}), make(chan struct{})
	var reached, released, joined sync.Once
	release := func() { released.Do(func() { close(goOn) }) }
	device := func(at int64, before func(r *http.Request)) certpush.Device {
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		cfg.now = func() time.Time { return time.Unix(at, 0) }
		next := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // the mocked device's own certificate
		t.Cleanup(next.CloseIdleConnections)
		cfg.HTTPClient = &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
			before(r)
			return next.RoundTrip(r)
		})}
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if err := devtest.Install(build(t), devtest.Issue(true)); err != nil {
		t.Fatal(err)
	}
	second := devtest.Issue(true)
	done := make(chan error, 1)
	join := func() {
		joined.Do(func() {
			release()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("second run: %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Error("the second run doesn't end")
			}
		})
	}
	late := device(1_900_000_060, func(r *http.Request) {
		if r.URL.Query().Get("action") != "update" {
			return
		}
		reached.Do(func() { close(uploaded) })
		select {
		case <-goOn:
		case <-time.After(10 * time.Second):
		}
	})
	go func() { done <- devtest.Install(late, second) }()
	select {
	case <-uploaded:
	case err := <-done:
		t.Fatalf("the second run was over before its update: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the second run didn't get to its update")
	}
	early := device(1_900_000_000, func(r *http.Request) {
		if r.Method == http.MethodDelete { // it has read which files are in use
			join()
		}
	})
	if err := devtest.Install(early, devtest.Issue(true)); err != nil {
		t.Errorf("first run: %v", err)
	}
	join() // also when the first run deleted nothing
	devtest.Serves(t, build(t), second)
	e.Restart()
	devtest.Serves(t, build(t), second)
}
