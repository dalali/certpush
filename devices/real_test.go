package devices

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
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

// newPrivateFile makes a file only its owner can read. A path that exists,
// a link included, is refused: the mode only counts for a file made here.
func newPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func TestNewPrivateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "errors")
	f, err := newPrivateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && i.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", i.Mode())
	}

	open := filepath.Join(dir, "open")
	if err := os.WriteFile(open, []byte("before"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), link); err != nil {
		t.Skip("no symlinks here")
	}
	for _, p := range []string{path, open, link} {
		if f, err := newPrivateFile(p); !errors.Is(err, fs.ErrExist) {
			if err == nil {
				f.Close()
			}
			t.Errorf("%s: an existing path wasn't refused: %v", filepath.Base(p), err)
		}
	}
	if b, _ := os.ReadFile(open); string(b) != "before" {
		t.Error("an existing file was changed")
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
