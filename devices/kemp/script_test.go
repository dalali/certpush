package kemp

import (
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

func TestFullScript(t *testing.T) {
	for variant, wrong := range map[string]string{"apikey": "CERTPUSH_KEMP_API_KEY", "password": "CERTPUSH_KEMP_PASSWORD"} {
		t.Run(variant, func(t *testing.T) {
			o := fakedev.Options{Variant: variant}
			devtest.Script{
				Name:    "kemp",
				Options: o,
				Build:   fromEnv,
				Secrets: []string{"certpush-fake"},
				Failures: []devtest.Failure{
					{Name: "wrong key or password", Env: map[string]string{wrong: "wrong-secret"}, Want: "refused the login"},
					{Name: "certificate refused", Fault: "import", Want: "addcert: HTTP 422"},
					{Name: "new intermediate refused", Fault: "intermediate", Cert: newIntermediate, Want: "intermediate certpushica"},
					{Name: "intermediate's name taken by another certificate", Fault: "other-intermediate", Want: "has another certificate under that name"},
					{Name: "key of another certificate", Cert: devtest.OtherKey, Want: "addcert: HTTP 422"},
					// Nothing restarts here, so a lost answer is an error; the
					// next run finds the new certificate in place.
					{Name: "answer lost", Fault: "cut", Want: "addcert", ServesNew: true},
				},
			}.Run(t)
		})
	}
}

// newIntermediate is a certificate from a CA the LoadMaster hasn't seen.
func newIntermediate(certpush.Certificate) (c certpush.Certificate) {
	c.CertPEM, c.ChainPEM, c.KeyPEM = testcert.Issued(true, devtest.Domain)
	return c
}

// A renewal by the same intermediate must get past the one that is already
// there; LoadMasters don't replace intermediates.
func TestRenewalWithTheSameIntermediate(t *testing.T) {
	devtest.Start(t, "kemp", fakedev.Options{})
	d, c := fromEnv(t), devtest.Issue(true)
	for range 2 {
		if err := devtest.Install(d, c); err != nil {
			t.Fatal(err)
		}
		if n := devtest.Serves(t, d, c); n != 2 {
			t.Fatalf("%d certificates served, want 2", n)
		}
	}
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "kemp", Build: build, With: []string{"import", "intermediate"}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "kemp", Build: build}.Run(t)
}

func build() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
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
