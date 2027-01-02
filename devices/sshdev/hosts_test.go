package sshdev

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// The presets with a mocked host of their own. It runs certpush's commands
// in a small shell of its own, on files in memory, and serves what those files
// hold.
var mockedHosts = []struct {
	name    string
	rsaOnly bool
	bugs    map[string]string // more than hostBugs
}{
	{"unifi", true, nil},
	{"esxi", false, nil},
	{"unraid", false, map[string]string{"another name only": "#753, the bundle is deleted and nothing notices"}},
}

// hostBugs are the harder cases that fail on every host for now.
var hostBugs = map[string]string{
	"another certificate's key":           "#743",
	"RSA certificate with an ECDSA key":   "#743",
	"no key":                              "#743",
	"half a key":                          "#743",
	"encrypted key":                       "#743",
	"half a certificate":                  "#743",
	"no certificate":                      "#743",
	"intermediate before the certificate": "#743",
	"restart after a refused certificate": "#743",
	"connection lost, then a restart":     "#749",
}

func presetFromEnv(name string) func() (certpush.Device, error) {
	return func() (certpush.Device, error) {
		cfg, err := PresetConfigFromEnv(name)
		if err != nil {
			return nil, err
		}
		return New(cfg)
	}
}

func buildPreset(name string) func(*testing.T) certpush.Device {
	return func(t *testing.T) certpush.Device {
		t.Helper()
		d, err := presetFromEnv(name)()
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
}

func TestHostsFullScript(t *testing.T) {
	for _, h := range mockedHosts {
		t.Run(h.name, func(t *testing.T) {
			devtest.Script{
				Name:    h.name,
				RSAOnly: h.rsaOnly,
				Build:   buildPreset(h.name),
				Failures: []devtest.Failure{
					{Name: "wrong password", Env: map[string]string{EnvPassword: "wrong-secret"}, Want: "ssh: connect"},
					{Name: "no lock", Fault: "lock", Want: "could not acquire the install lock"},
					{Name: "upload refused", Fault: "upload", Want: "old files left in place"},
					{Name: "disk full", Fault: "write", Want: "old files put back"},
					{Name: "restart refused", Fault: "reload", Want: "old files put back"},
				},
			}.Run(t)
		})
	}
}

func TestHostsHarderCases(t *testing.T) {
	for _, h := range mockedHosts {
		t.Run(h.name, func(t *testing.T) {
			bugs := maps.Clone(hostBugs)
			maps.Copy(bugs, h.bugs)
			devtest.Harder{Name: h.name, RSAOnly: h.rsaOnly, Build: presetFromEnv(h.name), Bugs: bugs}.Run(t)
		})
	}
}

// Every command of a renewal goes wrong once, in each of the ways that a
// command can.
func TestHostsEveryStep(t *testing.T) {
	for _, h := range mockedHosts {
		t.Run(h.name, func(t *testing.T) {
			s := devtest.Steps{Name: h.name, OwnContext: true, Build: presetFromEnv(h.name), With: []string{"reload"}}
			if h.name == "unifi" {
				s.Bugs = []devtest.StepBug{{Step: "power cut after write", Wrong: devtest.WrongThird, Why: "#749"}}
			}
			s.Run(t)
		})
	}
}

// startHost starts a mocked host with a first certificate on it, valid for
// longer than a week.
func startHost(t *testing.T, name string, faults ...string) (*fakedev.Fake, certpush.Device) {
	t.Helper()
	e := devtest.Start(t, name, fakedev.Options{Faults: faults})
	d := buildPreset(name)(t)
	works(t, d)
	return e, d
}

// works installs a new certificate, and it has to be served.
func works(t *testing.T, d certpush.Device) certpush.Certificate {
	t.Helper()
	c := devtest.Shaped(testcert.Shape{To: 30 * 24 * time.Hour})
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
	return c
}

// A console can put its own certificate in the place of one that ends soon.
// The check after the install has to say so, and a longer one works again.
func TestUniFiReplacesShortLived(t *testing.T) {
	_, d := startHost(t, "unifi", "replaces")
	for _, left := range []time.Duration{-time.Hour, 24 * time.Hour, 6 * 24 * time.Hour} {
		c := devtest.Shaped(testcert.Shape{From: -90 * 24 * time.Hour, To: left})
		err := devtest.Install(d, c)
		if err == nil {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			err = certpush.Verify(ctx, d.Address(), devtest.Domain, c.CertPEM)
			cancel()
		}
		if err == nil {
			t.Fatalf("%v left: success, and the console serves its own certificate", left)
		}
		works(t, d)
	}
	works(t, d)
}

// page asks a host's web server for a page, whatever its certificate is. An
// error means that no TLS connection came about.
func page(t *testing.T, d certpush.Device) (status int, leaf []byte, err error) {
	t.Helper()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // a fake
	}}
	r, err := c.Get("https://" + d.Address())
	if err != nil {
		return 0, nil, err
	}
	defer r.Body.Close()
	return r.StatusCode, r.TLS.PeerCertificates[0].Raw, nil
}

// A host can answer with HTTP 503 behind a certificate that is served well,
// or serve nothing at all after a restart, when the key is of a kind that it
// doesn't take. An RSA certificate has to bring it back, since SSH still works.
func TestESXiAfterAnECDSAKey(t *testing.T) {
	for _, key := range []string{"p256", "p384"} {
		t.Run(key, func(t *testing.T) {
			e, d := startHost(t, "esxi", "rsa-only", "no-fallback")
			if status, _, err := page(t, d); err != nil || status != http.StatusOK {
				t.Fatalf("with an RSA key: HTTP %d, %v", status, err)
			}
			c := devtest.Shaped(testcert.Shape{Key: key})
			if err := devtest.Install(d, c); err == nil {
				t.Log("open bug #746: the key isn't refused")
			} else {
				t.Error("bug #746 is gone: say here that the key is refused, and take the rest out: ", err)
			}
			e.Restart()
			e.Settle()
			status, leaf, err := page(t, d)
			switch key {
			case "p256":
				want, lerr := certpush.LeafFromPEM(c.CertPEM)
				if lerr != nil {
					t.Fatal(lerr)
				}
				if err != nil || status != http.StatusServiceUnavailable || !bytes.Equal(leaf, want.Raw) {
					t.Fatalf("HTTP %d, the new certificate %v, %v; want HTTP 503 behind the new certificate", status, bytes.Equal(leaf, want.Raw), err)
				}
			case "p384":
				c, err := tls.Dial("tcp", d.Address(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // a fake
				if err == nil {
					c.Close()
					t.Fatal("the TLS handshake works; want none")
				}
			}
			works(t, d)
			e.Restart()
			works(t, d)
			if status, _, err := page(t, d); err != nil || status != http.StatusOK {
				t.Fatalf("with an RSA key again: HTTP %d, %v", status, err)
			}
		})
	}
}

// Files that somebody left half done: whatever the host serves then, the next
// run puts both in order.
func TestHostsRepairFiles(t *testing.T) {
	for _, h := range mockedHosts {
		for _, what := range []string{"another key", "an empty certificate", "nothing"} {
			for _, fault := range []string{"", "no-fallback", "replaces"} {
				if fault == "no-fallback" && h.name != "esxi" || fault == "replaces" && h.name != "unifi" {
					continue
				}
				t.Run(strings.TrimSpace(h.name+" "+what+" "+fault), func(t *testing.T) {
					var faults []string
					if fault != "" {
						faults = []string{fault}
					}
					e, d := startHost(t, h.name, faults...)
					if err := e.Tamper(what); err != nil {
						t.Fatal(err)
					}
					e.Restart()
					works(t, d)
				})
			}
		}
	}
}

// The disk is full when the copies of the old files are made: the old
// certificate stays in use, and the next run with room again works.
func TestHostsNoRoomForTheCopy(t *testing.T) {
	for _, h := range mockedHosts {
		t.Run(h.name, func(t *testing.T) {
			e, d := startHost(t, h.name)
			old := works(t, d)
			if err := e.SetFaults("backup"); err != nil {
				t.Fatal(err)
			}
			err := devtest.Install(d, devtest.Issue(true))
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("got %v", err)
			}
			devtest.Serves(t, d, old)
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			next := devtest.Issue(true)
			err = devtest.Install(d, next)
			if err == nil {
				devtest.Serves(t, d, next)
				t.Fatal("bug #750 is gone: take this and the Skip out")
			}
			if errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "recovery copies already present") {
				t.Fatalf("not bug #750: %v", err)
			}
			devtest.Serves(t, d, old)
			t.Skip("bug #750: ", err)
		})
	}
}

// When an answer is lost, the next run has to stop until somebody has
// looked, and work after that.
func TestHostsLostAnswer(t *testing.T) {
	for _, h := range mockedHosts {
		for _, fault := range []string{"write-cut", "reload-cut", "reload-killed"} {
			t.Run(h.name+" "+fault, func(t *testing.T) {
				e := devtest.Start(t, h.name, fakedev.Options{})
				d := buildPreset(h.name)(t)
				if err := devtest.Install(d, devtest.Issue(true)); err != nil {
					t.Fatal(err)
				}
				if err := e.SetFaults(fault); err != nil {
					t.Fatal(err)
				}
				next := devtest.Issue(true)
				if err := devtest.Install(d, next); !errors.Is(err, certpush.ErrOutcomeUnknown) {
					t.Fatalf("wanted an open end, got %v", err)
				}
				if fault != "write-cut" {
					devtest.Serves(t, d, next)
				}
				if err := e.SetFaults(); err != nil {
					t.Fatal(err)
				}
				served := devtest.Now(t, d)
				left, _, _ := e.Inventory()
				if left == 0 {
					t.Error("nothing is left to look at")
				}
				if err := devtest.Install(d, devtest.Issue(true)); err == nil || !strings.Contains(err.Error(), installLockDir) || !e.AsksRecovery(err) {
					t.Fatalf("the next run didn't stop at what was left: %v", err)
				}
				if !devtest.Now(t, d).Equal(served) {
					t.Error("the run that stopped changed the certificate")
				}
				if now, _, _ := e.Inventory(); now != left {
					t.Errorf("the run that stopped left %d things on the host, and there were %d", now, left)
				}
				if !e.Recover() {
					t.Fatal("no recovery")
				}
				last := devtest.Issue(true)
				if err := devtest.Install(d, last); err != nil {
					t.Fatal("after the recovery: ", err)
				}
				devtest.Serves(t, d, last)
				if left, _, _ := e.Inventory(); left != 0 {
					t.Errorf("%d files of certpush are left", left)
				}
			})
		}
	}
}
