package devtest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/ciscoasa"
	"github.com/dalali/certpush/devices/jetkvm"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// oddDevice is a provider with a mistake, which Steps has to find. The first
// install on each mocked device goes right.
type oddDevice struct {
	certpush.Uploader
	active *atomic.Int32 // runs that haven't ended on this mocked device
	odd    func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, alone bool) error
}

func (o oddDevice) Install(ctx context.Context, c certpush.Certificate) error {
	alone := o.active.Add(1) == 1
	defer o.active.Add(-1)
	// The certificate that it comes with is the only one that signed itself.
	if now, err := certpush.Served(ctx, o.Address(), Domain); err == nil && bytes.Equal(now.RawIssuer, now.RawSubject) {
		return o.Uploader.Install(ctx, c)
	}
	return o.odd(ctx, o.Uploader, c, alone)
}

// oddSteps runs Steps on a provider with a mistake.
func oddSteps(t *testing.T, s Steps, odd func(context.Context, certpush.Uploader, certpush.Certificate, bool) error) []*stepCase {
	t.Helper()
	return oddStepsFor(t.Context(), t, s, odd)
}

func oddStepsFor(ctx context.Context, t *testing.T, s Steps, odd func(context.Context, certpush.Uploader, certpush.Certificate, bool) error) []*stepCase {
	t.Helper()
	active := map[string]*atomic.Int32{} // by address; Steps builds one device at a time
	s.Name = "jetkvm"
	s.Build = func() (certpush.Device, error) {
		cfg, err := jetkvm.ConfigFromEnv()
		if err != nil {
			return nil, err
		}
		d, err := jetkvm.New(cfg)
		if err != nil {
			return nil, err
		}
		if active[d.Address()] == nil {
			active[d.Address()] = &atomic.Int32{}
		}
		return oddDevice{d, active[d.Address()], odd}, nil
	}
	cases, err := s.cases(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return cases
}

// wrongs is everything that was wrong in the cases of one way, or of all.
func wrongs(cases []*stepCase, how fakedev.StepFault) string {
	var all []string
	for _, c := range cases {
		if how == "" || c.how == how {
			all = append(all, c.wrong...)
			if c.stopped != nil {
				all = append(all, c.stopped.Error())
			}
		}
	}
	return strings.Join(all, "\n")
}

func TestStepsFindMistakes(t *testing.T) {
	says := func(t *testing.T, got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%q is missing in:\n%.2000s", w, got)
			}
		}
	}
	honest := func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, _ bool) error {
		return d.Install(ctx, c)
	}

	t.Run("none", func(t *testing.T) {
		if got := wrongs(oddSteps(t, Steps{}, honest), ""); got != "" {
			t.Errorf("a provider without a mistake: %s", got)
		}
	})
	t.Run("always reports success", func(t *testing.T) {
		got := oddSteps(t, Steps{}, func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, _ bool) error {
			_ = d.Install(ctx, c)
			return nil
		})
		says(t, wrongs(got, fakedev.LostBefore), string(WrongSuccess))
		says(t, wrongs(got, fakedev.Refused), string(WrongSuccess))
	})
	t.Run("always reports a definite failure", func(t *testing.T) {
		bug := StepBug{Step: string(fakedev.LostAfter), Wrong: WrongDefinite, Why: "made up"}
		unseen := StepBug{Step: string(fakedev.LostAfter), Wrong: WrongSuccess, Why: "made up"}
		s := Steps{Bugs: []StepBug{bug, unseen}}
		got := oddSteps(t, s, func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, _ bool) error {
			_ = d.Install(ctx, c)
			return errors.New("fake: failed, near " + string(c.KeyPEM))
		})
		says(t, wrongs(got, fakedev.LostBefore), string(wrongFails))
		// The known bug covers its own words and nothing else at that step.
		lost := wrongs(got, fakedev.LostAfter)
		says(t, lost, string(wrongSecret), string(wrongNext))
		for _, c := range got {
			if c.how == fakedev.LostAfter && !slices.Contains(c.shown, bug) {
				t.Error("the known bug doesn't show")
			}
		}
		if hidden := s.hidden(got); len(hidden) != 1 || hidden[0] != unseen {
			t.Errorf("the bugs that don't show: %v, want the other one", hidden)
		}
		if strings.Contains(wrongs(got, ""), "PRIVATE KEY") {
			t.Error("the report has the key")
		}
	})
	t.Run("tells the key", func(t *testing.T) {
		leak := func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, _ bool) error {
			_ = d.Install(ctx, c)
			return fmt.Errorf("fake: %w near %s", certpush.ErrOutcomeUnknown, c.KeyPEM)
		}
		got := wrongs(oddSteps(t, Steps{}, leak), "")
		says(t, got, "the run tells", "the other run tells", "the next run tells")
	})
	t.Run("tells the key after a cut", func(t *testing.T) {
		got := oddSteps(t, Steps{After: "POST /"}, func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, _ bool) error {
			if err := d.Install(ctx, c); err != nil {
				return fmt.Errorf("%w near %s", err, c.KeyPEM)
			}
			return nil
		})
		says(t, wrongs(got, ""), "the run that is cut off tells")
	})
	t.Run("does nothing after another run", func(t *testing.T) {
		got := oddSteps(t, Steps{}, func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, alone bool) error {
			if !alone {
				return d.Install(ctx, c)
			}
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}} //nolint:gosec // a mocked device
			r, err := client.Get("https://" + d.Address() + "/")
			if err != nil {
				return err
			}
			return r.Body.Close()
		})
		says(t, wrongs(got, fakedev.Meanwhile), string(WrongSuccess))
	})
	t.Run("only the other run lies", func(t *testing.T) {
		got := oddSteps(t, Steps{}, func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, alone bool) error {
			if alone {
				return d.Install(ctx, c)
			}
			return nil
		})
		says(t, wrongs(got, fakedev.Meanwhile), string(wrongOtherLies))
		for _, c := range got {
			if c.how != fakedev.Meanwhile && (len(c.wrong) > 0 || c.stopped != nil) {
				t.Errorf("%s: %v, %v", c.title(), c.wrong, c.stopped)
			}
		}
	})
	t.Run("the time of all is up", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		var begun atomic.Int32
		never := func(context.Context, certpush.Uploader, certpush.Certificate, bool) error {
			begun.Add(1)
			<-release
			return nil
		}
		past, cancel := context.WithCancel(t.Context())
		cancel()
		for _, c := range oddStepsFor(past, t, Steps{}, never) {
			if !errors.Is(c.stopped, context.Canceled) || c.count > 0 {
				t.Errorf("%s: %v after %d renewals, want none", c.title(), c.stopped, c.count)
			}
		}
		// The limit of a run is far off; that of all of them counts.
		began := time.Now()
		soon, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		got := oddStepsFor(soon, t, Steps{run: time.Hour, grace: 200 * time.Millisecond}, never)
		if took := time.Since(began); took > 30*time.Second {
			t.Errorf("that took %s", took)
		}
		if begun.Load() == 0 || int(begun.Load()) > len(got) {
			t.Errorf("%d runs begun in %d cases, want one each at most", begun.Load(), len(got))
		}
		for _, c := range got {
			if !errors.Is(c.stopped, errStuck) && !errors.Is(c.stopped, context.DeadlineExceeded) {
				t.Errorf("%s: %v", c.title(), c.stopped)
			}
		}
	})
	t.Run("never ends", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		began := time.Now()
		got := oddSteps(t, Steps{run: 3 * time.Second, grace: 200 * time.Millisecond}, func(context.Context, certpush.Uploader, certpush.Certificate, bool) error {
			<-release
			return nil
		})
		for _, c := range got {
			if !errors.Is(c.stopped, errStuck) {
				t.Errorf("%s: %v, want the error of a run that doesn't end", c.title(), c.stopped)
			}
		}
		if took := time.Since(began); took > 30*time.Second {
			t.Errorf("that took %s", took)
		}
	})
	t.Run("the other run never ends", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		got := oddSteps(t, Steps{run: 3 * time.Second, grace: 200 * time.Millisecond}, func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, alone bool) error {
			if alone {
				return d.Install(ctx, c)
			}
			<-release
			return nil
		})
		says(t, wrongs(got, fakedev.Meanwhile), errStuck.Error())
	})
	t.Run("doesn't heed its context", func(t *testing.T) {
		got := oddSteps(t, Steps{}, func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, _ bool) error {
			return d.Install(context.WithoutCancel(ctx), c)
		})
		says(t, wrongs(got, between), "no step at all")
	})
	t.Run("has no last step", func(t *testing.T) {
		got := oddSteps(t, Steps{most: 2}, func(ctx context.Context, d certpush.Uploader, c certpush.Certificate, _ bool) error {
			for range 5 {
				if err := d.Install(ctx, c); err != nil {
					return err
				}
			}
			return nil
		})
		says(t, wrongs(got, ""), "more than 2 steps")
	})
}

// A first install that is gone after a restart is no start for the steps.
func TestStepsNeedAStartThatLasts(t *testing.T) {
	s := Steps{Name: "ciscoasa", Options: fakedev.Options{Faults: []string{"save"}}, Build: func() (certpush.Device, error) {
		cfg, err := ciscoasa.ConfigFromEnv()
		if err != nil {
			return nil, err
		}
		d, err := ciscoasa.New(cfg)
		if err != nil {
			return nil, err
		}
		return unsavedDevice{d}, nil
	}}
	cases, err := s.cases(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.stopped == nil || !strings.Contains(c.stopped.Error(), "the first install's certificate isn't served any more after a restart") {
			t.Errorf("%s: %v", c.title(), c.stopped)
		}
	}
}

// unsavedDevice doesn't tell that the device couldn't save.
type unsavedDevice struct{ certpush.Uploader }

func (u unsavedDevice) Install(ctx context.Context, c certpush.Certificate) error {
	_ = u.Uploader.Install(ctx, c)
	return nil
}

func TestLateCancel(t *testing.T) {
	t.Parallel()
	parent, cancel := context.WithCancel(context.Background())
	c := newLateCancel(parent, 3)
	for range 2 {
		if err := c.Err(); err != nil {
			t.Errorf("is cancelled too early: %v", err)
		}
	}
	if !errors.Is(c.Err(), context.Canceled) || !c.cancelled() {
		t.Error("isn't cancelled at the third time")
	}
	<-c.Done()
	c = newLateCancel(parent, 100)
	cancel()
	<-c.Done()
	if !errors.Is(c.Err(), context.Canceled) || c.cancelled() {
		t.Error("doesn't end with its parent")
	}
	short, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stop()
	c = newLateCancel(short, 100)
	<-c.Done()
	if !errors.Is(c.Err(), context.DeadlineExceeded) || c.cancelled() {
		t.Errorf("after its parent's deadline: %v", c.Err())
	}
}

func TestFollows(t *testing.T) {
	t.Parallel()
	a, b, c := Issue(true), Issue(true), Issue(true)
	der := func(c certpush.Certificate) []byte { p, _ := pem.Decode(c.CertPEM); return p.Bytes }
	for name, tc := range map[string]struct {
		uses [][]byte
		want bool
	}{
		"neither":         {nil, false},
		"only the other":  {[][]byte{der(b)}, false},
		"only this":       {[][]byte{der(a)}, false},
		"this, the other": {[][]byte{der(a), der(b)}, true},
		"the other, this": {[][]byte{der(b), der(a)}, false},
		"and once more":   {[][]byte{der(b), der(a), der(c), der(b)}, true},
	} {
		if got := follows(tc.uses, a, b); got != tc.want {
			t.Errorf("%s: %t", name, got)
		}
	}
	if follows([][]byte{der(a), der(b)}, certpush.Certificate{}, b) {
		t.Error("a run without a certificate was in use")
	}
}

// Only a CA certificate that leads to the test's root may be trusted, and no
// leaf or anything that can't be read.
func TestIssuers(t *testing.T) {
	t.Parallel()
	leaf, chain, _ := testcert.Make(testcert.Shape{Names: []string{Domain}, Intermediates: 2})
	roots := testcert.Roots()
	one, two := certpush.SplitLeaf(chain)
	own, err := x509.ParseCertificate(mustDER(roots))
	if err != nil {
		t.Fatal(err)
	}
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mustDER(leaf)[:100]})
	join := func(p ...[]byte) []byte { return bytes.Join(p, []byte("\n")) }
	for name, tc := range map[string]struct {
		c     certpush.Certificate
		roots []byte
		want  []byte
	}{
		"a whole chain":               {certpush.Certificate{CertPEM: leaf, ChainPEM: chain}, roots, append(bytes.Clone(one), two...)},
		"in the wrong order":          {certpush.Certificate{CertPEM: two, ChainPEM: join(leaf, one)}, roots, append(bytes.Clone(two), one...)},
		"the leaf alone":              {certpush.Certificate{CertPEM: leaf}, roots, nil},
		"cut short and no PEM":        {certpush.Certificate{CertPEM: bad, ChainPEM: []byte("fake: no certificate")}, roots, nil},
		"the one in between is away":  {certpush.Certificate{CertPEM: leaf, ChainPEM: one}, roots, nil},
		"another root":                {certpush.Certificate{CertPEM: leaf, ChainPEM: chain}, testcert.CSRCA(), nil},
		"a root beside the certified": {certpush.Certificate{CertPEM: leaf, ChainPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: own.Raw})}, roots, nil},
	} {
		if got := issuers(tc.c, tc.roots); !bytes.Equal(got, tc.want) {
			t.Errorf("%s: %d certificates are trusted, want %d", name, bytes.Count(got, []byte("BEGIN")), bytes.Count(tc.want, []byte("BEGIN")))
		}
	}
}

func mustDER(p []byte) []byte {
	b, _ := pem.Decode(p)
	if b == nil {
		panic("no PEM")
	}
	return b.Bytes
}

// After the chain a device may serve the test's own root, and no other.
func TestRootOf(t *testing.T) {
	t.Parallel()
	parse := func(p []byte) *x509.Certificate {
		c, err := x509.ParseCertificate(mustDER(p))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	leaf, chain, _ := testcert.Make(testcert.Shape{Names: []string{Domain}, WithRoot: true})
	_, other, _ := testcert.Make(testcert.Shape{Names: []string{Domain}, WithRoot: true})
	one, root := certpush.SplitLeaf(chain)
	_, otherRoot := certpush.SplitLeaf(other)
	roots := testcert.Roots()
	for name, tc := range map[string]struct {
		served []*x509.Certificate
		roots  []byte
		want   bool
	}{
		"its root":                  {[]*x509.Certificate{parse(leaf), parse(one), parse(root)}, roots, true},
		"another root of the tests": {[]*x509.Certificate{parse(leaf), parse(one), parse(otherRoot)}, roots, false},
		"a root of somebody else's": {[]*x509.Certificate{parse(leaf), parse(one), parse(root)}, otherRoot, false},
		"no root":                   {[]*x509.Certificate{parse(leaf), parse(one)}, roots, false},
		"the leaf alone":            {[]*x509.Certificate{parse(leaf)}, roots, false},
	} {
		if got := rootOf(tc.served, tc.roots); got != tc.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// The time of all the cases can be up while the mocked device restarts. No
// renewal and no other restart begins then, and nothing waits for the restart.
func TestStepsEndDuringARestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	began := time.Now()
	var late atomic.Int32
	got := oddStepsFor(ctx, t, Steps{Options: fakedev.Options{RestartTime: time.Hour}, grace: 2 * time.Second},
		func(run context.Context, d certpush.Uploader, c certpush.Certificate, _ bool) error {
			if ctx.Err() != nil {
				late.Add(1)
			}
			return d.Install(run, c)
		})
	if took := time.Since(began); took > 20*time.Second {
		t.Errorf("that took %s", took)
	}
	for _, c := range got {
		if !errors.Is(c.stopped, context.DeadlineExceeded) || len(c.wrong) > 0 || c.count > 1 {
			t.Errorf("%s: %v, %v after %d renewals", c.title(), c.stopped, c.wrong, c.count)
		}
	}
	if n := late.Load(); n > 0 {
		t.Errorf("%d renewals began after the end", n)
	}
}

// No renewal begins when the case is over.
func TestBoundedAfterTheEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &stepCase{ctx: ctx}
	_, err := c.bounded(ctx, func(context.Context) (certpush.Certificate, error) {
		t.Error("it runs")
		return certpush.Certificate{}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}
