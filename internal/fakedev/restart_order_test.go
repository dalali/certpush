package fakedev

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// Two binding changes can be accepted in quick succession, for example
// installing a certificate and then restoring the old one on rollback.
// The asynchronous restarts must apply them in the same order.
func TestRestartOrder(t *testing.T) {
	previous, err := factoryCert("previous")
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := factoryCert("candidate")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	w, err := startWeb(http.NotFoundHandler(), previous, time.Millisecond, &logger{w: &log})
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()

	// Queue multiple pairs of updates on one P without yielding between them.
	// The test intentionally creates competing runnable restart workers.
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	var want []string
	for range 10 {
		w.serve(candidate)
		w.serve(previous)
		want = append(want, describe(candidate), describe(previous))
	}
	w.restart.Wait()

	var got []string
	for _, line := range strings.Split(log.String(), "\n") {
		if _, cert, ok := strings.Cut(line, "web server back, serving "); ok {
			got = append(got, cert)
		}
	}
	if !slices.Equal(got, want) {
		t.Error("restart completion order differed from request order")
	}
	if w.pending.Load() != 0 {
		t.Fatal("restart wait returned with pending work")
	}
	conn, err := tls.Dial("tcp", w.addr, &tls.Config{InsecureSkipVerify: true}) // looking at the fake certificate, not trusting it
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if !bytes.Equal(conn.ConnectionState().PeerCertificates[0].Raw, previous.Certificate[0]) {
		t.Fatal("last restart did not restore the previous certificate")
	}
}

// A power cut takes back what was still to come: a queued restart with a
// certificate that nobody saved, and a change that would have come later.
func TestPowerCutForgetsWhatWasPlanned(t *testing.T) {
	saved, err := factoryCert("saved")
	if err != nil {
		t.Fatal(err)
	}
	unsaved, err := factoryCert("unsaved")
	if err != nil {
		t.Fatal(err)
	}
	e, err := Start("ciscoiosxe", Options{RestartTime: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.model = savedOnly{e, saved}
	for range 3 {
		e.web.serve(unsaved)
		e.later.after(10*time.Millisecond, func() { e.web.serve(unsaved) })
		e.cutPower()
		e.Settle()
		if got := e.Uses(e.web.addr); !bytes.Equal(got[len(got)-1], saved.Certificate[0]) {
			t.Fatal("the certificate that wasn't saved is served after the power cut")
		}
	}
}

// savedOnly is a device that saved one certificate.
type savedOnly struct {
	e    *Fake
	cert tls.Certificate
}

func (s savedOnly) reboot()                                      { s.e.web.swap(s.cert) }
func (s savedOnly) env(string) []string                          { return nil }
func (s savedOnly) ServeHTTP(http.ResponseWriter, *http.Request) {}

// A device has one of the two ways to restart at a step: with what it had
// saved, when the mocked one has saved state, or with everything it has.
func TestWhichRestartAtAStep(t *testing.T) {
	for _, info := range List() {
		e, err := Start(info.Name, Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, saves := e.model.(rebooter)
		all := e.StepFaults()
		if slices.Contains(all, PowerCut) != saves || slices.Contains(all, Restarted) == saves {
			t.Errorf("%s: saved state %v, step faults %q", info.Name, saves, all)
		}
		e.Close()
	}
}

// A device that restarts before anybody has changed it comes back and serves
// a certificate of its own, whatever fault it was started with.
func TestRestartOfANewDevice(t *testing.T) {
	for _, info := range List() {
		faults := []string{""}
		for _, f := range info.Faults {
			faults = append(faults, f.Name)
		}
		for _, variant := range append([]string{""}, info.Variants...) {
			for _, fault := range faults {
				t.Run(strings.Join([]string{info.Name, variant, fault}, " "), func(t *testing.T) {
					o := Options{Variant: variant, RestartTime: time.Millisecond}
					if fault != "" {
						o.Faults = []string{fault}
					}
					e, err := Start(info.Name, o)
					if err != nil {
						t.Fatal(err)
					}
					defer e.Close()
					e.Restart()
					e.Settle()
					for i, w := range append([]*webServer{e.web}, e.extra...) {
						if len(*w.certs.Load()) == 0 {
							t.Errorf("listener %d serves nothing after the restart", i+1)
						}
					}
				})
			}
		}
	}
}
