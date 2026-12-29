package legoflow

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Keep historical assertions concise; production must handle read errors.
func (s *state) loadFailures() *failures {
	f, err := s.readFailures()
	if err != nil {
		panic(err)
	}
	return f
}

func TestRunDamagedFailureStateStopsBeforeDeviceOrOrder(t *testing.T) {
	for _, tc := range []struct {
		name          string
		data          []byte
		force, verify bool
	}{
		{"corrupt offline", []byte("fixture-invalid-record"), false, true},
		{"null forced", []byte("null"), true, true},
		{"empty object", []byte("{}"), false, false},
		{"partial failure", []byte(`{"count":1}`), false, true},
		{"oversize forced verify disabled", bytes.Repeat([]byte(" "), 1<<17), true, false},
		{"directory forced verify disabled", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeCSRDev{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}}
			h := newHarness(t, func() []byte { t.Fatal("unexpected device probe"); return nil })
			o := h.opts()
			o.Force, o.Verify = tc.force, tc.verify
			st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
			path := st.path("failures", ".json")
			if tc.data == nil {
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			} else if err := writeFile(path, tc.data); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}

			r, err := Run(t.Context(), dev, o)
			if !errors.Is(err, errFailureState) || r.Renewed || dev.csrs != 0 || dev.imports != 0 || len(h.acme.orders) != 0 {
				t.Fatalf("damaged failure state did not stop run: renewed=%t err=%v", r.Renewed, err)
			}
			if strings.Contains(err.Error(), "fixture-invalid-record") || strings.Contains(err.Error(), filepath.Dir(path)) {
				t.Fatal("failure diagnostic exposed local state")
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("damaged state was removed or replaced")
			}
			if tc.data != nil {
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, tc.data) {
					t.Fatal("damaged state was altered")
				}
			}
		})
	}
}
