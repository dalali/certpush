package devices

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// TestRealScriptOnFakes rehearses the script for real devices on a few
// fakes, so that no time on a real one goes on mistakes in the script. One
// of them, OneView, makes its own signing requests.
func TestRealScriptOnFakes(t *testing.T) {
	for _, name := range []string{"bigip", "kemp", "oneview"} {
		t.Run(name, func(t *testing.T) {
			f, err := fakedev.Start(name, fakedev.Options{JobTime: 20 * time.Millisecond, RestartTime: 20 * time.Millisecond, Trust: testcert.CSRCA()})
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			badLogin := ""
			for _, kv := range f.Env() {
				k, v, _ := strings.Cut(kv, "=")
				t.Setenv(k, v)
				if strings.HasSuffix(k, "_PASSWORD") {
					badLogin = k + "=wrong-secret"
				}
			}
			devtest.Real{
				Build:       func() (certpush.Device, error) { return NewFromEnv(name) },
				BadLogin:    badLogin,
				Wait:        20 * time.Second,
				Quiet:       60 * time.Millisecond,
				CancelAfter: []time.Duration{time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond, 60 * time.Millisecond},
			}.Run(t)
		})
	}
}

// ownSetting tells whether a provider has a setting, going by its list.
func ownSetting(provider, setting string) bool {
	for _, i := range List() {
		if i.Name != provider {
			continue
		}
		for _, e := range i.EnvVars {
			if slices.Contains(strings.FieldsFunc(e, func(r rune) bool { return strings.ContainsRune(" ,()", r) }), setting) {
				return true
			}
		}
	}
	return false
}

func TestOwnSetting(t *testing.T) {
	for _, c := range []struct {
		provider, setting string
		want              bool
	}{
		{"bigip", "CERTPUSH_BIGIP_PASSWORD", true},
		{"ciscoasa", "CERTPUSH_CISCOASA_PASSWORD", true}, // listed as "A or B"
		{"bigip", "CERTPUSH_KEMP_PASSWORD", false},
		{"bigip", "CERTPUSH_BIGIP", false},
		{"none", "CERTPUSH_BIGIP_PASSWORD", false},
	} {
		if got := ownSetting(c.provider, c.setting); got != c.want {
			t.Errorf("ownSetting(%s, %s) = %t", c.provider, c.setting, got)
		}
	}
}
