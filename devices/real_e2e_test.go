//go:build e2e

package devices

import (
	"os"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
)

// TestRealDevice runs the script on the device CERTPUSH_E2E_DEVICE names,
// set up with the provider's usual CERTPUSH_* variables. Further settings:
//
//	CERTPUSH_E2E_DOMAIN     the name in the certificates
//	CERTPUSH_E2E_BAD_LOGIN  NAME=value, a login setting to get wrong
//	CERTPUSH_E2E_RSA_ONLY   the device takes no ECDSA keys
//	CERTPUSH_E2E_LEAF_ONLY  the device serves no intermediates
//
// It replaces the device's certificate with ones from a throwaway CA, so
// run it only on a device that is there for tests.
func TestRealDevice(t *testing.T) {
	name := os.Getenv("CERTPUSH_E2E_DEVICE")
	if name == "" {
		t.Skip("CERTPUSH_E2E_DEVICE not set")
	}
	devtest.Real{
		Build:    func() (certpush.Device, error) { return NewFromEnv(name) },
		Domain:   os.Getenv("CERTPUSH_E2E_DOMAIN"),
		BadLogin: os.Getenv("CERTPUSH_E2E_BAD_LOGIN"),
		RSAOnly:  os.Getenv("CERTPUSH_E2E_RSA_ONLY") != "",
		LeafOnly: os.Getenv("CERTPUSH_E2E_LEAF_ONLY") != "",
	}.Run(t)
}
