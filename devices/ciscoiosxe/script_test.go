package ciscoiosxe

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/ciscocli"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"privileged", "enable"} {
		t.Run(variant, func(t *testing.T) {
			failures := []devtest.Failure{
				{Name: "wrong password", Env: map[string]string{"CERTPUSH_CISCOIOSXE_PASSWORD": "wrong-secret"}, Want: "unable to authenticate"},
				{Name: "import refused", Fault: "import", Want: "import PKCS #12: "},
				{Name: "trustpoint refused", Fault: "commit", Want: "ip http secure-trustpoint: publication outcome unknown"},
				{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "does not match"},
				{Name: "connection lost in the import", Fault: "drop-import", Want: "ciscoiosxe: "},
				{Name: "connection lost before the restart", Fault: "drop-bind", Want: "ip http secure-trustpoint"},
				{Name: "not saved", Fault: "save", Want: "did not report [OK]", ServesNew: true},
				{Name: "connection lost at the start", Fault: "drop-status", Want: "ciscoiosxe: "},
				{Name: "connection lost while saving", Fault: "drop-save", Want: "ciscoiosxe: ", ServesNew: true},
			}
			if variant == "enable" {
				failures = []devtest.Failure{{Name: "wrong enable password", Env: map[string]string{"CERTPUSH_CISCOIOSXE_ENABLE_PASSWORD": "wrong-secret"}, Want: "enable failed"}}
			}
			devtest.Script{Name: "ciscoiosxe", Options: fakedev.Options{Variant: variant}, Build: fromEnv,
				Secrets: []string{"certpush-fake"}, Failures: failures}.Run(t)
		})
	}

	// A run that lost its connection around the restart is finished by the
	// same run again; without one, the restart isn't repeated.
	for _, fault := range []string{"drop-bind", "drop-restart", "drop-save"} {
		t.Run("same certificate after "+fault, func(t *testing.T) {
			var log strings.Builder
			e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{fault}, Log: &log})
			d, c := fromEnv(t), devtest.Issue(true)
			if err := devtest.Install(d, c); err == nil {
				t.Fatal("no error for a lost connection")
			}
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := devtest.Install(d, c); err != nil {
					t.Fatal(err)
				}
				devtest.Serves(t, d, c)
			}
			e.Close()
			imports, starts := strings.Count(log.String(), "crypto pki import"), strings.Count(log.String(), "web server restarting")
			if imports != 1 || starts != 1 {
				t.Fatalf("%d imports and %d restarts, want 1 of each:\n%s", imports, starts, &log)
			}
		})
	}
	// A run that loses its connection while the server is off turns it on
	// over a new one; when it can't, it says that the server may be off, and
	// a rerun leaves a server alone that is off.
	t.Run("connection lost while off", func(t *testing.T) {
		devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{"drop-restart"}})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "on again with the requested trustpoint") {
			t.Fatalf("got %v", err)
		}
		devtest.Serves(t, d, c)
	})
	t.Run("connection lost while off, no new one", func(t *testing.T) {
		var log strings.Builder
		e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{"drop-restart-locked"}, Log: &log})
		d, c := fromEnv(t), devtest.Issue(true)
		if err := devtest.Install(d, c); err == nil || !strings.Contains(err.Error(), "may be off now") || strings.Contains(err.Error(), "certpush-fake") {
			t.Fatalf("got %v", err)
		}
		if err := e.SetFaults(); err != nil {
			t.Fatal(err)
		}
		if err := devtest.Install(d, c); err == nil || !strings.Contains(err.Error(), "turn it on") {
			t.Fatalf("got %v", err)
		}
		e.Close()
		if strings.Contains(log.String(), "web server restarting") {
			t.Fatalf("turned on a server that was off:\n%s", &log)
		}
	})
}

// Every answer is slow: install, then renewals that change the key type.
func TestSlowAnswers(t *testing.T) {
	devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{"slow"}})
	d := fromEnv(t)
	for _, rsa := range []bool{true, false, true} {
		c := devtest.Issue(rsa)
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	}
}

// Somebody else gives the HTTPS server their own trustpoint while this run
// has it off and has lost its connection: certpush leaves that server alone
// and says it may be off, and the next run doesn't turn it on either.
func TestSomebodyElsesTrustpointWhileOff(t *testing.T) {
	var log strings.Builder
	e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{"drop-restart-rebind"}, Log: &log})
	d, c := fromEnv(t), devtest.Issue(true)
	if err := devtest.Install(d, c); err == nil || !strings.Contains(err.Error(), "isn't the new one any more") || !strings.Contains(err.Error(), "may be off now") {
		t.Fatalf("got %v", err)
	}
	if err := e.SetFaults(); err != nil {
		t.Fatal(err)
	}
	if err := devtest.Install(d, c); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("got %v", err)
	}
	e.Close()
	if strings.Contains(log.String(), "web server restarting") {
		t.Fatalf("turned on a server somebody else had changed:\n%s", &log)
	}
}

// The HTTPS server doesn't come back after its restart: the run says so
// and saves nothing.
// The same when it keeps its old trustpoint.
func TestServerStaysOff(t *testing.T) {
	for fault, want := range map[string]string{"stays-off": "did not come back", "bind-ignored": "does not use trustpoint"} {
		t.Run(fault, func(t *testing.T) {
			var log strings.Builder
			e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Faults: []string{fault}, Log: &log})
			err := devtest.Install(fromEnv(t), devtest.Issue(true))
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v", err)
			}
			if strings.ContainsAny(err.Error(), "\r\n") || strings.Contains(err.Error(), "HTTP secure server status:") {
				t.Fatal("post-restart error included the device status response")
			}
			e.Close()
			if strings.Contains(log.String(), "write memory") {
				t.Fatal("saved a configuration whose HTTPS server doesn't serve the new certificate")
			}
		})
	}
}

// Clean-up removes the trustpoints and key pairs of earlier certpush
// certificates of both key types and nothing else; one that is cut off, or
// whose key pairs the device keeps, still leaves a working run, and the next
// run finishes it.
func TestCleanupAcrossKeyTypes(t *testing.T) {
	for _, fault := range []string{"drop-cleanup", "zeroize"} {
		t.Run(fault, func(t *testing.T) {
			var log strings.Builder
			e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Log: &log})
			d := fromEnv(t)
			var names []string
			for i, rsa := range []bool{true, false, true} {
				if i == 1 {
					if err := e.SetFaults(fault); err != nil {
						t.Fatal(err)
					}
				}
				if i == 2 {
					if err := e.SetFaults(); err != nil {
						t.Fatal(err)
					}
				}
				c := devtest.Issue(rsa)
				if err := devtest.Install(d, c); err != nil {
					t.Fatalf("install %d: %v", i+1, err)
				}
				devtest.Serves(t, d, c)
				leaf, _ := certpush.LeafFromPEM(c.CertPEM)
				names = append(names, ciscocli.TrustpointName("certpush", leaf))
			}
			e.Close()
			l := log.String()
			for _, want := range []string{"no crypto pki trustpoint " + names[0], "no crypto pki trustpoint " + names[1],
				"crypto key zeroize rsa " + names[0], "crypto key zeroize ec " + names[1]} {
				if !strings.Contains(l, want) {
					t.Errorf("never sent %q", want)
				}
			}
			// A key pair the device kept goes on the next run.
			if n := strings.Count(l, "crypto key zeroize rsa "+names[0]); fault == "zeroize" && n != 2 {
				t.Errorf("the kept key pair was asked to go %d times, want 2", n)
			}
			for _, kept := range []string{names[2], "theirs"} {
				if strings.Contains(l, "no crypto pki trustpoint "+kept) || strings.Contains(l, "zeroize rsa "+kept) || strings.Contains(l, "zeroize ec "+kept) {
					t.Errorf("removed %s", kept)
				}
			}
		})
	}
}

// quick is build with short waits for a prompt and for the web server.
func quick() (certpush.Device, error) {
	d, err := build()
	if err == nil {
		d.(*Device).cfg.Timeout = 4 * time.Second
		d.(*Device).cfg.probeTimeout = 4 * time.Second
	}
	return d, err
}

// The four late refusal cases previously recorded as known errors in the
// step matrix must retain unknown disposition once the new certificate is
// already in use. Exercise each named fault directly as well.
func TestLateRenewalRefusalWithCertificateInUse(t *testing.T) {
	for _, how := range []fakedev.StepFault{fakedev.Refused, fakedev.Thrown} {
		for _, step := range []string{"write memory", "ip http secure-server"} {
			t.Run(string(how)+"/"+step, func(t *testing.T) {
				e := devtest.Start(t, "ciscoiosxe", fakedev.Options{})
				d := fromEnv(t)
				old := devtest.Issue(true)
				if err := devtest.Install(d, old); err != nil {
					t.Fatal(err)
				}
				devtest.Serves(t, d, old)
				next := devtest.Issue(false)
				e.SpoilStepAt(step, how)
				err := devtest.Install(d, next)
				if e.Spoiled() != step {
					t.Fatalf("expected fault at %s, got %s", step, e.Spoiled())
				}
				devtest.Serves(t, d, next)
				var refused interface{ DeviceRefused() }
				if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refused) {
					t.Fatalf("incorrect overall disposition: %v", err)
				}
			})
		}
	}
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "ciscoiosxe", Build: quick, With: []string{"import", "commit", "other-serial"}}.Run(t)
}

func TestEveryStepWithACopiedFile(t *testing.T) {
	devtest.Steps{Name: "ciscoiosxe", Options: fakedev.Options{Variant: "scp"}, Build: quick, With: []string{"import"}}.Run(t)
}

// An import that is broken off leaves its trustpoint empty.
func TestEveryStepAfterAnEmptyTrustpoint(t *testing.T) {
	devtest.Steps{Name: "ciscoiosxe", Build: quick, After: "crypto pki import"}.Run(t)
}

func TestHarderCases(t *testing.T) {
	// A run that loses the device while the web server is off turns it on
	// again, for which it gets time of its own.
	devtest.Harder{Name: "ciscoiosxe", Build: quick, Grace: 30 * time.Second}.Run(t)
}

func build() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	cfg.Timeout = 10 * time.Second
	return New(cfg)
}

func fromEnv(t *testing.T) certpush.Device {
	t.Helper()
	d, err := build()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Check the exact intermediate served by the local fixture after each
// trustpoint change, rather than just checking the number of certificates.
// https://www.cisco.com/c/en/us/support/docs/security-vpn/public-key-infrastructure-pki/220422-configure-ca-signed-certificates-with-io.html
func TestRotationServesChangedIntermediate(t *testing.T) {
	devtest.Start(t, "ciscoiosxe", fakedev.Options{Variant: "privileged"})
	d := fromEnv(t)
	for _, rsa := range []bool{true, false, true} {
		leaf, intermediate, key := testcert.Issued(rsa, devtest.Domain)
		c := certpush.Certificate{CertPEM: leaf, ChainPEM: intermediate, KeyPEM: key}
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		if n := devtest.Serves(t, d, c); n != 2 {
			t.Fatalf("served %d certificates, want two", n)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		got, err := certpush.ServedChain(ctx, d.Address(), devtest.Domain)
		cancel()
		want, parseErr := certpush.LeafFromPEM(intermediate)
		if err != nil || parseErr != nil || len(got) != 2 || !got[1].Equal(want) {
			t.Fatal("the fixture did not serve the newly supplied intermediate")
		}
	}
}

// A lost reply during an HTTPS restart must not turn recovery into a
// second import when a renewal changes the kind of key.
// https://www.cisco.com/c/en/us/support/docs/security-vpn/public-key-infrastructure-pki/220422-configure-ca-signed-certificates-with-io.html
func TestIOSXEKeyTypeSwitchAfterLostRestartReply(t *testing.T) {
	var log strings.Builder
	e := devtest.Start(t, "ciscoiosxe", fakedev.Options{Log: &log})
	d := fromEnv(t)
	first := devtest.Issue(true)
	if err := devtest.Install(d, first); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, first)
	for _, rsa := range []bool{false, true} {
		c := devtest.Issue(rsa)
		if err := e.SetFaults("drop-restart"); err != nil {
			t.Fatal(err)
		}
		if err := devtest.Install(d, c); err == nil {
			t.Fatal("the fixture lost the restart reply, but the run claimed success")
		}
		if err := e.SetFaults(); err != nil {
			t.Fatal(err)
		}
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	}
	e.Close()
	if n := strings.Count(log.String(), "crypto pki import"); n != 3 {
		t.Fatalf("wanted three imports across the initial install and two switches, got %d", n)
	}
	if n := strings.Count(log.String(), "web server restarting"); n != 3 {
		t.Fatalf("wanted one restart per certificate, got %d", n)
	}
}

// The synthetic SCP sink closes immediately after its final ACK and zero
// SSH exit status. Check the same first-install path exercised by every
// copied-file fault case without running the entire fault matrix.
func TestIOSXESCPCompletedPeerClose(t *testing.T) {
	devtest.Start(t, "ciscoiosxe", fakedev.Options{Variant: "scp", RestartTime: 20 * time.Millisecond})
	d, err := quick()
	if err != nil {
		t.Fatal(err)
	}
	c := devtest.Issue(false)
	if err := devtest.Install(d, c); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
}
