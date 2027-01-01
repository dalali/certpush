package devtest

import (
	"maps"
	"os"
	"testing"

	"github.com/dalali/certpush/internal/fakedev"
)

// The harder cases connect to every address they find in the settings, so
// what the person running the tests has set for a real device must be gone:
// another provider's settings, and this one's that the mocked device doesn't
// set.
func TestHarderUsesOnlyTheMockedDevicesSettings(t *testing.T) {
	inherited := map[string]string{
		"CERTPUSH_KEMP_URL":              "https://192.0.2.1",
		"CERTPUSH_KEMP_PASSWORD":         "fixture-private",
		"CERTPUSH_NETSCALER_VERIFY_ADDR": "192.0.2.1:443",
		"CERTPUSH_NETSCALER_CERTKEY":     "fixture-private",
		"CERTPUSH_NETSCALER_MADE_UP":     "fixture-private",
	}
	for k, v := range inherited {
		t.Setenv(k, v)
	}
	t.Run("harder", func(t *testing.T) {
		e := Start(t, "netscaler", fakedev.Options{})
		onlyFrom(t, e)
		if got, want := ours(os.Environ()), ours(e.Env()); !maps.Equal(got, want) {
			// The values may be a real device's, so they stay out of this.
			t.Errorf("%d settings are left and %d are the mocked device's, or their values differ", len(got), len(want))
		}
		if _, ok := os.LookupEnv("CERTPUSH_KEMP_URL"); ok {
			t.Error("another provider's setting is still there")
		}
	})
	for k, v := range inherited {
		if got := os.Getenv(k); got != v {
			t.Errorf("%s isn't back after the test", k)
		}
	}
}
