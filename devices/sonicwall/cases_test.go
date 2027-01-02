package sonicwall

import (
	"errors"
	"strings"
	"testing"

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

// A firewall without room for another certificate refuses each import. The
// message has to say where to make room.
func TestNoRoom(t *testing.T) {
	e := devtest.Start(t, "sonicwall", fakedev.Options{Variant: "7.3"})
	d, first := device(t), devtest.Issue(true)
	install(t, d, first)
	if err := e.SetFaults("store-full"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		err := devtest.Install(d, devtest.Issue(true))
		if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "delete old certpush- ones in Device > Settings > Certificates") {
			t.Fatal(err)
		}
		devtest.Serves(t, d, first)
	}
	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	install(t, d, devtest.Issue(true))
}

// A firewall can want a CA's root before it lets a certificate be chosen. Once
// it came with one import, later ones do without.
func TestRootWanted(t *testing.T) {
	devtest.Start(t, "sonicwall", fakedev.Options{Faults: []string{"root-wanted"}})
	d, first := device(t), devtest.Issue(true)
	install(t, d, first) // its chain ends at a root
	made := func(root bool) certpush.Certificate {
		return devtest.Shaped(testcert.Shape{Intermediates: 2, WithRoot: root})
	}
	err := devtest.Install(d, made(false))
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "import its CA's root certificate") {
		t.Fatal(err)
	}
	devtest.Serves(t, d, first)
	install(t, d, made(true))
	install(t, d, devtest.Issue(true)) // the first CA's root is there still
}

// Once an ECDSA certificate is in use, an RSA one can wait for a restart. No
// run may call that done, and the restart brings it.
func TestRSAAfterECDSA(t *testing.T) {
	e := devtest.Start(t, "sonicwall", fakedev.Options{Faults: []string{"keeps-ecdsa"}})
	d := device(t)
	install(t, d, devtest.Issue(true))
	install(t, d, devtest.Issue(false))
	ec, rsa := devtest.Issue(false), devtest.Issue(true)
	install(t, d, ec)
	for i := range 2 { // and the same certificate again is no success either
		err := devtest.Install(d, rsa)
		if err == nil || i == 0 && (!errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "restart_required=APPLIANCE")) {
			t.Fatalf("run %d: %v", i+1, err)
		}
		devtest.Serves(t, d, ec)
	}
	e.Restart()
	devtest.Serves(t, d, rsa)
	if err := devtest.Install(d, rsa); err != nil {
		t.Fatal("the same one after the restart: ", err)
	}
	install(t, d, devtest.Issue(true))
}

// A restart right after a commit can bring the certificate before it back. The
// new one is then on the firewall and not in use, so the run with it has to
// say what to delete, and the next renewal works.
func TestRestartTooSoon(t *testing.T) {
	e := devtest.Start(t, "sonicwall", fakedev.Options{Faults: []string{"saved-late"}})
	d, old, lost := device(t), devtest.Issue(true), devtest.Issue(true)
	install(t, d, old)
	install(t, d, lost)
	e.Restart()
	devtest.Serves(t, d, old)
	err := devtest.Install(d, lost)
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "if an interrupted run left it there") {
		t.Fatal(err)
	}
	devtest.Serves(t, d, old)
	install(t, d, devtest.Issue(true))
}
