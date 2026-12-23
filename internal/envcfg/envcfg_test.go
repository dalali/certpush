package envcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReader(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(f, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERTPUSH_TEST_HOST", "h1")
	t.Setenv("CERTPUSH_TEST_FLAG", "true")
	t.Setenv("CERTPUSH_TEST_WAIT", "3s")
	t.Setenv("CERTPUSH_TEST_FILE", f)
	r := New("test", "TEST")
	if r.Str("HOST", true) != "h1" || r.Default("PORT", "22") != "22" || !r.Bool("FLAG", false) ||
		r.Duration("WAIT", time.Minute) != 3*time.Second || string(r.File("FILE")) != "data" || r.File("NONE") != nil {
		t.Fatal("unexpected values")
	}
	if r.Bool("UNSET", true) != true || r.Duration("UNSET", time.Minute) != time.Minute {
		t.Fatal("defaults not used")
	}
	if err := r.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestReaderErrors(t *testing.T) {
	t.Setenv("CERTPUSH_TEST_FLAG", "maybe")
	t.Setenv("CERTPUSH_TEST_WAIT", "soon")
	t.Setenv("CERTPUSH_TEST_FILE", filepath.Join(t.TempDir(), "missing.pem"))
	r := New("test", "TEST")
	if r.Bool("FLAG", true) != true {
		t.Fatal("bad bool should return default")
	}
	if r.Duration("WAIT", time.Second) != time.Second {
		t.Fatal("bad duration should return default")
	}
	r.File("FILE")
	r.Str("USER", true)
	err := r.Err()
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{"test: ", "missing settings: CERTPUSH_TEST_USER", "CERTPUSH_TEST_FLAG", "CERTPUSH_TEST_WAIT", "CERTPUSH_TEST_FILE"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
}
