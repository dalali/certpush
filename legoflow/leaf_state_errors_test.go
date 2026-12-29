package legoflow

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"github.com/dalali/certpush"
	"os"
	"strings"
	"testing"
	"time"
)

func readLeaf(path string) *x509.Certificate {
	leaf, _ := readLeafPEM(path)
	return leaf
}

func readLeafPEM(path string) (*x509.Certificate, []byte) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	leaf, err := certpush.LeafFromPEM(data)
	if err != nil {
		return nil, nil
	}
	return leaf, data
}

func (s *state) loadIssued() *x509.Certificate    { c, _ := s.loadStateLeaf("issued"); return c }
func (s *state) loadInstalled() *x509.Certificate { c, _ := s.loadStateLeaf("certs"); return c }
func (s *state) loadStateLeaf(kind string) (*x509.Certificate, []byte) {
	return readLeafPEM(s.path(kind, ".pem"))
}

func TestRunRejectsDamagedStoredCertificate(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		force      bool
		write      func(string, []byte) error
	}{
		{"offline issued", "issued", false, func(path string, _ []byte) error { return writeFile(path, []byte("fixture invalid content")) }},
		{"offline installed", "certs", false, func(path string, pem []byte) error {
			return writeFile(path, append(pem, []byte("fixture invalid content")...))
		}},
		{"forced installed directory", "certs", true, func(path string, _ []byte) error { return os.MkdirAll(path, 0700) }},
		{"forced oversized issuance", "issued", true, func(path string, _ []byte) error { return writeFile(path, bytes.Repeat([]byte(" "), (1<<20)+1)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeCSRDev{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}}
			h := newHarness(t, func() []byte { t.Fatal("unexpected device probe"); return nil })
			o := h.opts()
			o.Force = tc.force
			o.Verify = false
			st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
			_, good := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
			if err := st.saveInstalled(good); err != nil {
				t.Fatal(err)
			}
			if err := st.saveIssued(good); err != nil {
				t.Fatal(err)
			}
			path := st.path(tc.kind, ".pem")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := tc.write(path, good); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(path)
			want := errIssuedState
			if tc.kind == "certs" {
				want = errInstalledState
			}
			r, err := Run(t.Context(), dev, o)
			if !errors.Is(err, want) || r.Renewed || dev.csrs != 0 || dev.imports != 0 || len(h.acme.orders) != 0 {
				t.Fatalf("damaged state did not stop renewal: %v", err)
			}
			if strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "fixture invalid content") {
				t.Fatal("state error leaked path or data")
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("damaged state replaced")
			}
			if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
				t.Fatal("damaged state modified")
			}
		})
	}
}

func TestRunMissingIssuedStateAllowsValidInstalledBundleFallback(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}}
	h := newHarness(t, func() []byte { return nil })
	o := h.opts()
	st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	_, data := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.ca.cert.Raw})...)
	if err := st.saveInstalled(data); err != nil {
		t.Fatal(err)
	}
	r, err := Run(t.Context(), dev, o)
	if err != nil || r.Renewed || len(h.acme.orders) != 0 || dev.installs != 0 {
		t.Fatalf("valid bundle with absent issuance: %v", err)
	}
	got, err := os.ReadFile(st.path("certs", ".pem"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("installed bundle changed")
	}
}
