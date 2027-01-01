package devtest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
)

// What a device might say in an error, and must never reach the output.
const said = "words-of-the-device"

// talker is a device whose every error quotes it.
type talker struct {
	addr string
	err  error
}

func (d talker) Name() string    { return "talker" }
func (d talker) Address() string { return d.addr }
func (d talker) Install(context.Context, certpush.Certificate) error {
	return d.err
}

// TestTalkerRun is the run whose output TestErrorsStayOut reads.
func TestTalkerRun(t *testing.T) {
	kind := os.Getenv("DEVTEST_TALKER")
	if kind == "" {
		t.Skip("only for TestErrorsStayOut")
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	log, err := os.Create(os.Getenv("DEVTEST_ERRORS"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	t.Setenv("CERTPUSH_TALKER_PASSWORD", "right")
	Real{
		Build: func() (certpush.Device, error) {
			d := talker{addr: srv.Listener.Addr().String()}
			switch kind {
			case "status":
				d.err = fmt.Errorf("talker: import: %w", &httpx.StatusError{Code: 400, Body: said})
			case "plain":
				d.err = errors.New("talker: import: " + said)
			case "silent": // takes everything and never serves it
			case "settings":
				if os.Getenv("CERTPUSH_TALKER_PASSWORD") == "wrong" {
					return nil, errors.New("talker: bad setting " + said)
				}
			}
			return d, nil
		},
		BadLogin: "CERTPUSH_TALKER_PASSWORD=wrong",
		// The fixture serves from the start, so a look that succeeds returns
		// once the quiet time is over and the wait is only an upper bound. For
		// "silent" and "settings" the run then waits out the bound several
		// times on purpose, so theirs is kept short; it is still ten times what
		// a TLS handshake here takes under -race. 50 ms was too short for that.
		Errors: log, Wait: wait(kind), Quiet: time.Millisecond,
		CancelAfter: []time.Duration{time.Millisecond},
	}.Run(t)
}

func wait(kind string) time.Duration {
	if kind == "silent" || kind == "settings" {
		return 500 * time.Millisecond
	}
	return 10 * time.Second
}

// The errors of a run can quote the device, so the test's output only says
// what kind they were.
func TestErrorsStayOut(t *testing.T) {
	for kind, want := range map[string][]string{
		"status":   {"installing a certificate: HTTP status 400", "not because the login was refused: HTTP status 400"},
		"plain":    {"installing a certificate: an error (its text is kept out of this output)"},
		"silent":   {"the expected certificate wasn't served within", "a wrong login was taken"},
		"settings": {"certpush refused the setting itself"},
	} {
		t.Run(kind, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "errors")
			cmd := exec.Command(os.Args[0], "-test.run=^TestTalkerRun$", "-test.v")
			cmd.Env = append(os.Environ(), "DEVTEST_TALKER="+kind, "DEVTEST_ERRORS="+log)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatal("the run passed on a device that takes no certificate")
			}
			if strings.Contains(string(out), said) {
				t.Errorf("the output quotes the device:\n%s", out)
			}
			for _, w := range want {
				if !strings.Contains(string(out), w) {
					t.Errorf("the output doesn't say %q:\n%s", w, out)
				}
			}
			full, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if kind != "silent" && !bytes.Contains(full, []byte(said)) {
				t.Error("the full error isn't in the separate file")
			}
			// Not the timeout of the check that the deadline cut short.
			if kind == "silent" && !bytes.Contains(full, []byte("served within 500ms: another certificate is served\n")) {
				t.Errorf("the separate file doesn't say why nothing was found:\n%s", full)
			}
		})
	}
}

func TestLoginRefused(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{fmt.Errorf("x: %w", &httpx.StatusError{Code: 401}), true},
		{&httpx.StatusError{Code: 403}, true},
		{&httpx.StatusError{Code: 500, Body: "HTTP 401"}, false},
		{errors.New("oneview: POST request failed (HTTP 401)"), true},
		{errors.New("ssh: handshake failed: ssh: unable to authenticate"), true},
		{errors.New("paloalto: import certpush: (code 403): the API key was refused, or its admin has too few rights"), true},
		{errors.New("dial tcp: connection refused"), false},
		{context.DeadlineExceeded, false},
	} {
		if got := loginRefused(c.err); got != c.want {
			t.Errorf("loginRefused(%v) = %t", c.err, got)
		}
	}
}

// swapper is a device that serves what it was given. Its Install takes
// took to finish, gives up when ctx ends first (unless deaf is set, when it
// doesn't look at ctx), returns fail instead of installing when that is
// set, and serves extra in place of the chain when that is set. With
// dropped set, giving up at ctx's end returns dropped in place of ctx's
// error, as a device reached over SSH does when its connection is closed.
type swapper struct {
	addr    string
	cert    *atomic.Pointer[tls.Certificate]
	took    time.Duration
	extra   []byte
	deaf    bool
	fail    error
	dropped error
}

func newSwapper(t *testing.T, took time.Duration, extra []byte) swapper {
	t.Helper()
	certPEM, keyPEM := testcert.SelfSigned(Domain)
	first, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	d := swapper{cert: &atomic.Pointer[tls.Certificate]{}, took: took, extra: extra}
	d.cert.Store(&first)
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return d.cert.Load(), nil }}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	d.addr = srv.Listener.Addr().String()
	return d
}

func (d swapper) Name() string    { return "swapper" }
func (d swapper) Address() string { return d.addr }
func (d swapper) Install(ctx context.Context, c certpush.Certificate) error {
	if d.deaf {
		time.Sleep(d.took)
	} else {
		select {
		case <-ctx.Done():
			if d.dropped != nil {
				return d.dropped
			}
			return ctx.Err()
		case <-time.After(d.took):
		}
	}
	if d.fail != nil {
		return d.fail
	}
	chain := c.ChainPEM
	if d.extra != nil {
		chain = d.extra
	}
	pair, err := tls.X509KeyPair(append(append([]byte{}, c.CertPEM...), chain...), c.KeyPEM)
	if err != nil {
		return err
	}
	d.cert.Store(&pair)
	return nil
}

func TestCutOffTellsEarlyFromInterrupted(t *testing.T) {
	r := Real{Domain: Domain}
	_, interrupted, err := r.cutOff(newSwapper(t, 0, nil), 300*time.Millisecond)
	if err != nil || interrupted {
		t.Fatalf("a run that finished early counted as cut off (interrupted %t, error %v)", interrupted, err)
	}
	_, interrupted, err = r.cutOff(newSwapper(t, time.Minute, nil), 20*time.Millisecond)
	if err == nil || !interrupted {
		t.Fatalf("a run still working at its deadline wasn't counted as cut off (interrupted %t, error %v)", interrupted, err)
	}
}

// TestCancelRehearsal is the run whose output TestCancelledRunsCount reads.
func TestCancelRehearsal(t *testing.T) {
	kind := os.Getenv("DEVTEST_CANCEL")
	if kind == "" {
		t.Skip("only for TestCancelledRunsCount")
	}
	took := time.Duration(0)
	if kind != "early" {
		took = 300 * time.Millisecond
	}
	d := newSwapper(t, took, nil)
	d.deaf = kind == "deaf" || kind == "unrelated"
	switch kind {
	case "unrelated":
		d.fail = errors.New("fake: the device refused the upload")
	case "dropped":
		d.dropped = fmt.Errorf("fake: upload over SSH: %w", io.EOF)
	case "dropped-ssh":
		d.dropped = fmt.Errorf("fake: run the install command: %w", &ssh.ExitMissingError{})
	}
	Real{
		Build:  func() (certpush.Device, error) { return d, nil },
		Domain: Domain, Wait: 5 * time.Second, Quiet: time.Millisecond,
		CancelAfter: []time.Duration{20 * time.Millisecond, 100 * time.Millisecond},
	}.cancelledRuns(t)
}

// Runs that end before their cancel don't count as cancelled runs, and a
// rehearsal where none was cut off fails.
func TestCancelledRunsCount(t *testing.T) {
	for kind, want := range map[string]struct {
		pass bool
		says []string
	}{
		"early": {false, []string{"finished before its cancel after 20ms, so not cut off", "cancelling wasn't tried"}},
		"slow":  {true, []string{"cut off by its cancel after 20ms", "cut off by its cancel after 100ms"}},
		// A provider that doesn't stop at its deadline and succeeds, or fails
		// for another reason, wasn't cut off by the cancel.
		"deaf":      {false, []string{"passed, but the provider went on and succeeded, so not counted", "cancelling wasn't tried"}},
		"unrelated": {false, []string{"failed with an error that isn't the cancel, so not counted", "cancelling wasn't tried"}},
		// A device reached over SSH reports the cancel as a dropped
		// connection, after its deadline.
		"dropped":     {true, []string{"cut off by its cancel after 20ms, which dropped the connection", "cut off by its cancel after 100ms, which dropped the connection"}},
		"dropped-ssh": {true, []string{"cut off by its cancel after 20ms, which dropped the connection", "cut off by its cancel after 100ms, which dropped the connection"}},
	} {
		t.Run(kind, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestCancelRehearsal$", "-test.v")
			cmd.Env = append(os.Environ(), "DEVTEST_CANCEL="+kind)
			out, err := cmd.CombinedOutput()
			if (err == nil) != want.pass {
				t.Fatalf("passed: %t, want %t:\n%s", err == nil, want.pass, out)
			}
			for _, w := range want.says {
				if !strings.Contains(string(out), w) {
					t.Errorf("the output doesn't say %q:\n%s", w, out)
				}
			}
			if !want.pass && strings.Contains(string(out), "cut off by its cancel") {
				t.Errorf("an early run was reported as cut off:\n%s", out)
			}
		})
	}
}

func TestChainProblem(t *testing.T) {
	c := Issue(true)
	pair, err := tls.X509KeyPair(append(append([]byte{}, c.CertPEM...), c.ChainPEM...), c.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	right := parse(t, pair.Certificate)
	_, otherCA, _ := testcert.Issued(true, Domain)
	wrong := parse(t, [][]byte{pair.Certificate[0], pemDER(t, otherCA)})
	leafOnly := right[:1]
	for _, tc := range []struct {
		name     string
		served   []*x509.Certificate
		leafOnly bool
		ok       bool
	}{
		{"the test CA's chain", right, false, true},
		{"another intermediate", wrong, false, false},
		{"another intermediate on a leaf-only device", wrong, true, false},
		{"one too many", append(append([]*x509.Certificate{}, right...), right[1]), false, false},
		{"leaf alone", leafOnly, false, false},
		{"leaf alone on a leaf-only device", leafOnly, true, true},
	} {
		p := Real{LeafOnly: tc.leafOnly}.chainProblem(tc.served, c)
		if (p == "") != tc.ok {
			t.Errorf("%s: problem %q", tc.name, p)
		}
	}
	// And through the script's own wait: a wrong intermediate fails it.
	d := newSwapper(t, 0, otherCA)
	if err := d.Install(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if p := (Real{Domain: Domain}).chainProblem(mustServed(t, d), c); p == "" {
		t.Error("a device serving another intermediate passed")
	}
}

func parse(t *testing.T, ders [][]byte) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func pemDER(t *testing.T, p []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(p)
	if b == nil {
		t.Fatal("no PEM")
	}
	return b.Bytes
}

func mustServed(t *testing.T, d certpush.Device) []*x509.Certificate {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	chain, err := certpush.ServedChain(ctx, d.Address(), Domain)
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

func TestSteadyReportsAcceptedLeavesThatKeepChanging(t *testing.T) {
	const child = "CERTPUSH_STEADY_ROTATING_FIXTURE"
	const unstable = "an acceptable certificate was served, but no acceptable leaf stayed steady for 100ms within 500ms"
	const connection = "the expected certificate wasn't served within 500ms: the connection failed"
	kind := os.Getenv(child)
	if kind == "" {
		for _, tc := range []struct {
			kind, want, unwanted string
		}{
			{"rotating", unstable, connection},
			{"connection", connection, unstable},
			{"connection-after-leaf", connection, unstable},
		} {
			t.Run(tc.kind, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSteadyReportsAcceptedLeavesThatKeepChanging$")
				cmd.Env = append(os.Environ(), child+"="+tc.kind)
				out, err := cmd.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 || ctx.Err() != nil || !bytes.Contains(out, []byte(tc.want)) || bytes.Contains(out, []byte(tc.unwanted)) {
					t.Fatalf("fixture did not report %q: %v\n%s", tc.want, err, out)
				}
			})
		}
		return
	}
	// No socket or cryptography is needed to exercise steady's leaf tracking.
	// A real TLS handshake under race instrumentation can consume the whole
	// short fixture deadline even when the server is healthy. Keep the quiet
	// window and deadline, but drive them with synctest's virtual clock.
	synctest.Test(t, func(t *testing.T) {
		leaves := []*x509.Certificate{{Raw: []byte("first")}, {Raw: []byte("second")}}
		var probes int
		Real{
			Build: func() (certpush.Device, error) { return talker{}, nil },
			Wait:  500 * time.Millisecond,
			Quiet: 100 * time.Millisecond,
			probe: func(ctx context.Context, _, _ string) ([]*x509.Certificate, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if kind == "connection" || (kind == "connection-after-leaf" && probes > 0) {
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("fixture connection failure")}
				}
				leaf := leaves[probes%len(leaves)]
				probes++
				return []*x509.Certificate{leaf}, nil
			},
		}.steady(t, func([]*x509.Certificate) error { return nil })
	})
}

func TestSteadyAcceptsAnUnchangingLeaf(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		leaf := &x509.Certificate{Raw: []byte("steady")}
		start := time.Now()
		chain := Real{
			Build: func() (certpush.Device, error) { return talker{}, nil },
			Wait:  500 * time.Millisecond,
			Quiet: 100 * time.Millisecond,
			probe: func(ctx context.Context, _, _ string) ([]*x509.Certificate, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return []*x509.Certificate{leaf}, nil
			},
		}.steady(t, func([]*x509.Certificate) error { return nil })
		if len(chain) != 1 || chain[0] != leaf || time.Since(start) != 100*time.Millisecond {
			t.Fatal("steady did not return the unchanged leaf after the quiet window")
		}
	})
}
