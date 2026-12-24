package ome

import (
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

func TestFullScript(t *testing.T) {
	devtest.Script{Name: "ome", Build: fromEnv, Chain: 1, Secrets: []string{"certpush-fake"}, Failures: []devtest.Failure{
		{Name: "wrong password", Env: map[string]string{"CERTPUSH_OME_PASSWORD": "wrong-secret"}, Want: "HTTP 401"},
		{Name: "leaf only not allowed", Env: map[string]string{"CERTPUSH_OME_ALLOW_LEAF_ONLY": "false"}, Want: "CERTPUSH_OME_ALLOW_LEAF_ONLY"},
		{Name: "no signing request", Fault: "csr", Want: "generate CSR returned HTTP 500"},
		{Name: "import refused", Fault: "import", Want: "upload certificate returned HTTP 400"},
		{Name: "upload cut short", Fault: "cut-short", Want: "the new certificate isn't served"},
		{Name: "certificate for another request", Cert: devtest.AnotherRequest, Want: "do not match the appliance CSR"},
	}}.Run(t)

	t.Run("answer lost in the restart", func(t *testing.T) {
		devtest.Start(t, "ome", fakedev.Options{Faults: []string{"import-cut"}})
		d := fromEnv(t)
		c, err := devtest.InstallCSR(d, nil)
		if err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
	})
	// certpush import on its own has no signing request to compare with; the
	// appliance's own check has to stop a certificate for another key.
	t.Run("another key, in a separate run", func(t *testing.T) {
		devtest.Start(t, "ome", fakedev.Options{})
		before := devtest.Now(t, fromEnv(t))
		if err := fromEnv(t).(*Device).ImportSigned(t.Context(), devtest.AnotherRequest(certpush.Certificate{})); err == nil {
			t.Fatal("took a certificate for another key")
		}
		if !devtest.Now(t, fromEnv(t)).Equal(before) {
			t.Fatal("the served certificate changed")
		}
	})
}

func fromEnv(t *testing.T) certpush.Device {
	t.Helper()
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.settle = 2 * time.Second
	return d
}
