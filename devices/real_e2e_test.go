//go:build e2e

package devices

import (
	"os"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
)

// TestRealDevice runs the script on the device CERTPUSH_E2E_DEVICE names,
// set up with the provider's usual CERTPUSH_* variables. It replaces the
// device's certificate with ones from a throwaway CA, so it is for devices
// that are there for tests, and runs only with
// CERTPUSH_E2E_REPLACE_CERTIFICATES=yes. Further settings:
//
//	CERTPUSH_E2E_DOMAIN     the name in the certificates
//	CERTPUSH_E2E_BAD_LOGIN  NAME=value, a login setting of this provider to get wrong
//	CERTPUSH_E2E_RSA_ONLY   the device takes no ECDSA keys
//	CERTPUSH_E2E_LEAF_ONLY  the device serves no intermediates
//	CERTPUSH_E2E_ERRORS     a file for the full text of errors, which can
//	                        quote the device; the output only has their kind
func TestRealDevice(t *testing.T) {
	name := os.Getenv("CERTPUSH_E2E_DEVICE")
	if name == "" || os.Getenv("CERTPUSH_E2E_REPLACE_CERTIFICATES") != "yes" {
		t.Skip("needs CERTPUSH_E2E_DEVICE and CERTPUSH_E2E_REPLACE_CERTIFICATES=yes")
	}
	r := devtest.Real{
		Build:    func() (certpush.Device, error) { return NewFromEnv(name) },
		Domain:   os.Getenv("CERTPUSH_E2E_DOMAIN"),
		BadLogin: os.Getenv("CERTPUSH_E2E_BAD_LOGIN"),
		RSAOnly:  os.Getenv("CERTPUSH_E2E_RSA_ONLY") != "",
		LeafOnly: os.Getenv("CERTPUSH_E2E_LEAF_ONLY") != "",
	}
	if k, _, _ := strings.Cut(r.BadLogin, "="); r.BadLogin != "" && !ownSetting(name, k) {
		t.Fatalf("CERTPUSH_E2E_BAD_LOGIN names a setting that %s doesn't have", name)
	}
	if p := os.Getenv("CERTPUSH_E2E_ERRORS"); p != "" {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		r.Errors = f
	}
	r.Run(t)
}
