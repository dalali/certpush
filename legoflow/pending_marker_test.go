package legoflow

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunRejectsDamagedPendingVerificationState(t *testing.T) {
	const sentinel = "synthetic-marker-content"
	for _, tc := range []struct {
		name   string
		force  bool
		verify bool
		write  func(string, []byte) error
	}{
		{"offline corrupt", false, true, func(path string, _ []byte) error {
			return os.WriteFile(path, []byte(sentinel), 0o600)
		}},
		{"forced corrupt tail", true, true, func(path string, bundle []byte) error {
			return os.WriteFile(path, append(bundle, sentinel...), 0o600)
		}},
		{"forced verify disabled directory", true, false, func(path string, _ []byte) error {
			return os.Mkdir(path, 0o700)
		}},
		{"verify disabled dangling symlink", false, false, func(path string, _ []byte) error {
			return os.Symlink(filepath.Join(filepath.Dir(path), "missing"), path)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
			probes := 0
			h := newHarness(t, func() []byte { probes++; return nil })
			o := h.opts()
			st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
			confirmed, bundle := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
			if err := st.saveIssued(bundle); err != nil {
				t.Fatal(err)
			}
			if err := st.saveInstalled(bundle); err != nil {
				t.Fatal(err)
			}
			path := st.path("pending-verification", ".pem")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := tc.write(path, bundle); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(path)
			o.Force, o.Verify = tc.force, tc.verify
			clients := 0
			client := newClient
			newClient = func(ctx context.Context, o Options, dir string) (acmeClient, error) {
				clients++
				return client(ctx, o, dir)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := Run(ctx, dev, o); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled run must stop first: %v", err)
			}
			r, err := Run(t.Context(), dev, o)
			if !errors.Is(err, errPendingVerificationState) || r.Renewed {
				t.Fatalf("expected damaged-state refusal: %+v %v", r, err)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), path) {
				t.Fatalf("error leaked fixture data or a local path: %v", err)
			}
			if probes != 0 || clients != 0 || len(h.acme.orders) != 0 || dev.installs != 0 {
				t.Fatal("damaged marker did not stop before device and ACME actions")
			}
			if got := st.loadInstalled(); got == nil || !got.Equal(confirmed) {
				t.Fatal("damaged marker changed installed state")
			}
			if got := st.loadIssued(); got == nil || !got.Equal(confirmed) {
				t.Fatal("damaged marker changed issued state")
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("damaged marker disappeared or was replaced")
			}
			if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
				t.Fatal("damaged marker data was changed")
			}
		})
	}
}

func TestRunAbsentAndValidPendingVerificationState(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
	h := newHarness(t, func() []byte { return nil })
	o := h.opts()
	st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	_, confirmed := h.ca.issue(t, h.now.Add(-2*time.Hour), 90*24*time.Hour, o.Domains...)
	_, pending := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	bundle := append(pending, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.ca.cert.Raw})...)
	if err := st.saveIssued(confirmed); err != nil {
		t.Fatal(err)
	}
	if err := st.saveInstalled(confirmed); err != nil {
		t.Fatal(err)
	}
	if r, err := Run(t.Context(), dev, o); err != nil || r.Renewed {
		t.Fatalf("absent marker should keep ordinary offline fallback: %+v %v", r, err)
	}
	if err := st.saveIssued(bundle); err != nil {
		t.Fatal(err)
	}
	if err := st.savePendingVerification(bundle); err != nil {
		t.Fatal(err)
	}
	o.Verify = false
	if r, err := Run(t.Context(), dev, o); !errors.Is(err, ErrNotServed) || r.Renewed {
		t.Fatalf("disabled verification must not hide existing unresolved state on an offline retry: %+v %v", r, err)
	}
	if len(h.acme.orders) != 0 || dev.installs != 0 {
		t.Fatal("offline checks unexpectedly ordered or installed")
	}
	o.Force, o.Verify = true, true
	refusal := errors.New("synthetic definite refusal")
	dev.installErr = refusal
	if r, err := Run(t.Context(), dev, o); !errors.Is(err, refusal) || r.Renewed {
		t.Fatalf("expected definite refusal after valid-marker preflight: %+v %v", r, err)
	}
	if got, err := os.ReadFile(st.path("pending-verification", ".pem")); err != nil || !bytes.Equal(got, bundle) {
		t.Fatal("definite refusal did not restore the exact saved certificate bundle")
	}
	if len(h.acme.orders) != 1 || dev.installs != 1 {
		t.Fatal("valid marker did not allow one explicit install attempt")
	}
}
