package sshdev

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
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
