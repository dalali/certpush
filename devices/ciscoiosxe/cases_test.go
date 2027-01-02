package ciscoiosxe

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

func device(t *testing.T) certpush.Device {
	t.Helper()
	d, err := quick()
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

// An HTTPS server can take a certificate that it can't work with, and then no
// connection works. The run or the check after it has to say so, the
// certificate before it stays on the device, and the next good one brings the
// server back.
func TestCertificateThatBreaksHTTPS(t *testing.T) {
	for name, bad := range map[string]testcert.Shape{
		"for signatures only": {RSACA: true, SignOnly: true},
		"from an ECDSA CA":    {},
	} {
		t.Run(name, func(t *testing.T) {
			e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{"picky"}})
			d := device(t)
			install(t, d, devtest.Shaped(testcert.Shape{RSACA: true}))
			before, _, _ := e.Inventory()
			c := devtest.Shaped(bad)
			if err := devtest.Install(d, c); err != nil && !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatal("no connection works, and the run says: ", err)
			} else if err == nil && devtest.Verify(t.Context(), d.Address(), devtest.Domain, c.CertPEM) == nil {
				t.Fatal("no connection works, and nothing says so")
			}
			if after, _, _ := e.Inventory(); after <= before {
				t.Errorf("%d things of certpush on the device, %d before: the certificate before it is gone", after, before)
			}
			if _, err := certpush.Served(t.Context(), d.Address(), devtest.Domain); err == nil {
				t.Fatal("the mocked device still answers")
			}
			for range 2 {
				install(t, d, devtest.Shaped(testcert.Shape{RSACA: true}))
			}
			if end, _, _ := e.Inventory(); end > before {
				t.Errorf("%d things of certpush on the device in the end, %d before", end, before)
			}
		})
	}
}

// Imports that don't make a usable trustpoint leave the old one in use, and
// the next renewal clears up what they left.
func TestImportsWithoutACertificate(t *testing.T) {
	leafOnly := devtest.Shaped(testcert.Shape{RSACA: true})
	leafOnly.ChainPEM = nil
	for _, c := range []struct {
		name, fault string
		cert        certpush.Certificate
	}{
		{"no subject", "picky", devtest.Shaped(testcert.Shape{RSACA: true, NoCN: true})},
		{"no issuer", "picky", leafOnly},
		{"an ECDSA key", "rsa-only", devtest.Shaped(testcert.Shape{Key: "p256"})},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{c.fault}})
			d, first := device(t), devtest.Shaped(testcert.Shape{RSACA: true})
			install(t, d, first)
			before, _, _ := e.Inventory()
			for range 2 {
				err := devtest.Install(d, c.cert)
				if err == nil || !strings.Contains(err.Error(), "import") {
					t.Fatal(err)
				}
				devtest.Serves(t, d, first)
			}
			install(t, d, devtest.Shaped(testcert.Shape{RSACA: true}))
			if after, _, _ := e.Inventory(); after > before {
				t.Errorf("%d things of certpush on the device after the next renewal, %d before", after, before)
			}
		})
	}
}

// A restart in the middle of a run brings the saved trustpoint back, with the
// server on. The next run starts from there.
func TestRestartInTheMiddle(t *testing.T) {
	for _, fault := range []string{"drop-bind", "drop-restart-locked", "drop-save"} {
		t.Run(fault, func(t *testing.T) {
			e := devtest.Start(t, "ciscoiosxe", fakedev.Options{})
			d, first, lost := device(t), devtest.Issue(true), devtest.Issue(true)
			install(t, d, first)
			if err := e.SetFaults(fault); err != nil {
				t.Fatal(err)
			}
			if err := devtest.Install(d, lost); !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatal(err)
			}
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			e.Restart()
			devtest.Serves(t, d, first)
			install(t, d, lost) // what was lost with the restart goes in again
			install(t, d, devtest.Issue(true))
		})
	}
}

// Where nothing answers at the address of the web server, the run can't see
// the new certificate. The check after it fails, and the certificate before
// it stays on the device.
func TestWebServerOnAnotherPort(t *testing.T) {
	e := devtest.Start(t, "ciscoiosxe", fakedev.Options{})
	install(t, device(t), devtest.Issue(true))
	before, _, _ := e.Inventory()
	t.Setenv("CERTPUSH_CISCOIOSXE_HTTPS_ADDR", "127.0.0.1:1")
	d, next := device(t), devtest.Issue(true)
	if err := devtest.Install(d, next); err != nil && !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal("the new certificate is in use, and the run says: ", err)
	}
	if devtest.Verify(t.Context(), d.Address(), devtest.Domain, next.CertPEM) == nil {
		t.Fatal("the check passed where nothing answers")
	}
	if after, _, _ := e.Inventory(); after <= before {
		t.Errorf("%d things of certpush on the device, %d before: the certificate before it is gone", after, before)
	}
}

// The power goes right after the HTTPS server was told to start with the new
// certificate, which isn't saved yet: the saved one is served again.
func TestPowerCutBeforeSaving(t *testing.T) {
	e := devtest.Start(t, "ciscoiosxe", fakedev.Options{RestartTime: 50 * time.Millisecond})
	d, first := device(t), devtest.Issue(true)
	install(t, d, first)
	e.SpoilStepAt("ip http secure-server", fakedev.PowerCut)
	if err := devtest.Install(d, devtest.Issue(true)); !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	e.Settle()
	devtest.Serves(t, d, first)
	install(t, d, devtest.Issue(true))
}
