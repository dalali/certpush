package legoflow

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dalali/certpush/internal/fakedev"
)

// fakeSelection reads CERTPUSH_E2E_FAKES: nil for every fake, or the names
// it lists. A name that isn't a fake is an error, so a typo can't run no
// life at all and pass.
func fakeSelection(env string, fakes []fakedev.Info) (map[string]bool, error) {
	if strings.TrimSpace(env) == "" {
		return nil, nil
	}
	known := map[string]bool{}
	for _, f := range fakes {
		known[f.Name] = true
	}
	only := map[string]bool{}
	var unknown []string
	for _, n := range strings.Split(env, ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if !known[n] {
			unknown = append(unknown, n)
		}
		only[n] = true
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("CERTPUSH_E2E_FAKES names no fake device: %s", strings.Join(unknown, ", "))
	}
	if len(only) == 0 {
		return nil, fmt.Errorf("CERTPUSH_E2E_FAKES selects no fake device")
	}
	return only, nil
}

func TestFakeSelection(t *testing.T) {
	fakes := []fakedev.Info{{Name: "bigip"}, {Name: "netapp"}}
	if only, err := fakeSelection("", fakes); only != nil || err != nil {
		t.Fatalf("empty: %v %v", only, err)
	}
	if only, err := fakeSelection(" bigip, netapp ", fakes); err != nil || !only["bigip"] || !only["netapp"] || len(only) != 2 {
		t.Fatalf("two names: %v %v", only, err)
	}
	for _, env := range []string{"bigipp", "bigip,netap", ","} {
		if _, err := fakeSelection(env, fakes); err == nil {
			t.Errorf("%q: want an error", env)
		}
	}
}
