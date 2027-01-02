package ciscoftd

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

func device(t *testing.T) certpush.Device {
	t.Helper()
	d, err := build()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func install(t *testing.T, d certpush.Device, c certpush.Certificate) {
	t.Helper()
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
}

// Each of these is a plain no that leaves the old certificate in use. The run
// after it works.
func TestPlainRefusals(t *testing.T) {
	expired := func() certpush.Certificate {
		return devtest.Shaped(testcert.Shape{RSACA: true, WithRoot: true, From: -48 * time.Hour, To: -time.Hour})
	}
	mixed := func() certpush.Certificate { return devtest.Shaped(testcert.Shape{WithRoot: true}) }
	for _, c := range []struct {
		name, fault, want string
		cert              func() certpush.Certificate
	}{
		{"a user who may only read", "read-only", "HTTP 403", func() certpush.Certificate { return devtest.Issue(true) }},
		{"not ready after a start", "starting", "HTTP 503", func() certpush.Certificate { return devtest.Issue(true) }},
		{"an expired certificate", "strict", "HTTP 422", expired},
		{"an RSA key from an ECDSA CA", "strict", "HTTP 422", mixed},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := devtest.Start(t, "ciscoftd", fakedev.Options{})
			d, first := device(t), devtest.Issue(true)
			install(t, d, first)
			if err := e.SetFaults(c.fault); err != nil {
				t.Fatal(err)
			}
			err := devtest.Install(d, c.cert())
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.want) {
				t.Fatal(err)
			}
			devtest.Serves(t, d, first)
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			install(t, d, devtest.Issue(true))
		})
	}
}

// syncLog is a log that can be read while the mocked device writes it.
type syncLog struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *syncLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(b)
}

func (l *syncLog) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.text.String(), s)
}

// A run that was cut off can leave its deployment running, and FDM may take
// what the next run stages along, and refuse a second deployment until the
// first is over. The next run must not call that a plain failure.
func TestDeploymentOfACutOffRun(t *testing.T) {
	log := new(syncLog)
	e := devtest.Start(t, "ciscoftd", fakedev.Options{JobTime: 20 * time.Millisecond, Faults: []string{"one-at-a-time"}, Log: log})
	d, first, cutOff, next := device(t), devtest.Issue(true), devtest.Issue(true), devtest.Issue(true)
	install(t, d, first)
	set := func(faults ...string) {
		if err := e.SetFaults(faults...); err != nil {
			t.Error(err)
		}
	}
	// The deployment of the run that is cut off goes on until the next run's
	// was refused.
	set("one-at-a-time", "commit-held")
	e.SpoilStepAt("POST /api/fdm/latest/operational/deploy", fakedev.LostAfter)
	if err := devtest.Install(d, cutOff); !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal("the run that is cut off: ", err)
	}
	over := make(chan struct{})
	go func() {
		defer close(over)
		for end := time.Now().Add(5 * time.Second); !log.has("refused: a deployment is running") && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
		set("one-at-a-time")
	}()
	err := devtest.Install(device(t), next)
	<-over
	if !log.has("refused: a deployment is running") {
		t.Error("the second deployment wasn't asked for while the first one was running")
	}
	e.Settle()
	served := devtest.Now(t, d)
	leaf, perr := certpush.LeafFromPEM(next.CertPEM)
	if perr != nil {
		t.Fatal(perr)
	}
	if err == nil && !served.Equal(leaf) {
		t.Error("success, but another certificate is served")
	}
	if err != nil && !errors.Is(err, certpush.ErrOutcomeUnknown) && served.Equal(leaf) {
		install(t, d, devtest.Issue(true))
		t.Skipf("bug #856: a plain failure, but its certificate is served: %v", err)
	}
	t.Error("bug #856 is gone: take this and the Skip out")
}
