package legoflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/lego"
)

func TestStateFilenameRoundTrip(t *testing.T) {
	dir := t.TempDir()
	domains := []string{strings.Repeat("d", 60) + ".example.test"}
	addr := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".example.test:8883"
	dev := fakeDev{"ssh", addr}
	states := []*state{
		newState(dir, dev, domains, ""),
		newState(dir, dev, domains, "https://ca.example.test/directory"),
		newState(dir, fakeDev{"ssh", addr + "9"}, domains, ""),
	}
	if got := newState(dir, dev, domains, lego.LEDirectoryProduction).key; got != states[0].key {
		t.Fatal("explicit default CA used another key")
	}
	seen := map[string]bool{}
	for _, s := range states {
		if seen[s.key] || len(s.key+".json") > 255 || !strings.Contains(s.key, "~") {
			t.Fatalf("invalid bounded identity %q", s.key)
		}
		seen[s.key] = true
		if err := s.checkWritable(); err != nil {
			t.Fatal(err)
		}
		a, ap := leaf(t, t0, 90*24*time.Hour, domains[0])
		b, bp := leaf(t, t0, 90*24*time.Hour, domains[0])
		if err := s.saveInstalled(ap); err != nil {
			t.Fatal(err)
		}
		if err := s.saveIssued(bp); err != nil {
			t.Fatal(err)
		}
		if err := s.recordFailure(t0, errors.New("test error")); err != nil {
			t.Fatal(err)
		}
		if c := s.loadInstalled(); c == nil || !a.Equal(c) {
			t.Fatal("wrong installed record")
		}
		if c := s.loadIssued(); c == nil || !b.Equal(c) {
			t.Fatal("wrong issued record")
		}
		if f := s.loadFailures(); f == nil || f.Count != 1 || !f.Last.Equal(t0) {
			t.Fatalf("wrong failure record: %+v", f)
		}
	}
}

func TestStateFilenameBoundsAndLegacyNames(t *testing.T) {
	for _, n := range []int{30, 250, 251} {
		dir := t.TempDir()
		domains := []string{"example.test"}
		addr := strings.Repeat("a", n-len("ssh__")-len(domains[0]))
		s := newState(dir, fakeDev{"ssh", addr}, domains, "")
		historic := safeName("ssh_" + addr + "_" + domains[0])
		digest := sha256.Sum256([]byte(fmt.Sprintf("%q/%q/%q/%q", "ssh", addr, domains[0], lego.LEDirectoryProduction)))
		want := fmt.Sprintf("~%x", digest)
		if n == 251 {
			want = historic[:48] + want
		}
		if s.key != want || s.historicalKey != historic {
			t.Fatalf("incorrect opaque or preserved bounded name at %d", n)
		}
		_, buf := leaf(t, t0, 90*24*time.Hour, domains[0])
		for _, kind := range []string{"certs", "issued"} {
			if err := writeFile(filepath.Join(dir, kind, historic+".pem"), buf); err != nil {
				t.Fatal(err)
			}
		}
		if s.loadInstalled() != nil || s.loadIssued() != nil {
			t.Fatalf("ambiguous states must not be adopted (length %d)", n)
		}
	}
}

func TestStateOpaqueNamesSeparateFormerCollisions(t *testing.T) {
	dir := t.TempDir()
	dev := fakeDev{"fixture-provider", "first:443"}
	domain := []string{"*.example.test"}
	ca := "https://ca.example.test/directory"
	s := newState(dir, dev, domain, ca)
	collision := newState(dir, dev, []string{"_.example.test"}, ca)
	if s.historicalKey != collision.historicalKey || s.key == collision.key {
		t.Fatal("fixture must collide only under the old naming scheme")
	}
	if !strings.HasPrefix(s.key, "~") || len(s.key) != 65 || strings.Contains(s.key, dev.Name()) {
		t.Fatal("new short key is not opaque")
	}
	others := []*state{
		newState(dir, fakeDev{"other-provider", dev.addr}, domain, ca),
		newState(dir, fakeDev{dev.name, "first_443"}, domain, ca),
		newState(dir, dev, domain, ca+"/"),
		newState(dir, dev, domain, ""),
	}
	for i, other := range others {
		if s.key == other.key {
			t.Fatalf("canonical tuple field variant %d shared a key", i)
		}
	}
	if s.key != newState(dir, dev, []string{"*.EXAMPLE.TEST."}, ca).key {
		t.Fatal("case or trailing dot changed the normalized identity")
	}
	a, ap := leaf(t, t0, 90*24*time.Hour, domain[0])
	b, bp := leaf(t, t0, 90*24*time.Hour, domain[0])
	for _, err := range []error{s.saveInstalled(ap), collision.saveInstalled(bp), s.saveIssued(ap), collision.saveIssued(bp)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range []struct {
		st   *state
		want []byte
	}{{s, a.Raw}, {collision, b.Raw}} {
		if got := pair.st.loadInstalled(); got == nil || !bytes.Equal(got.Raw, pair.want) {
			t.Fatal("installed state shared across former collision")
		}
		if got := pair.st.loadIssued(); got == nil || !bytes.Equal(got.Raw, pair.want) {
			t.Fatal("issued state shared across former collision")
		}
	}
	for _, other := range others {
		if other.loadInstalled() != nil || other.loadIssued() != nil {
			t.Fatal("persisted state leaked across canonical tuple identities")
		}
	}
}

func TestRunFreshOpaqueState(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"fixture-provider", "fixture:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	if r, err := Run(t.Context(), dev, o); err != nil || !r.Renewed {
		t.Fatalf("fresh ordinary issuance: %v %v", r.Reason, err)
	}
	if r, err := Run(t.Context(), dev, o); err != nil || r.Renewed || len(h.acme.orders) != 1 || dev.installs != 1 {
		t.Fatalf("opaque state did not prevent duplicate work after restart: %v %v", r.Reason, err)
	}
}

func TestRunBoundedStateDoesNotDuplicateOrder(t *testing.T) {
	domains := []string{strings.Repeat("d", 60) + ".example.test"}
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", strings.Repeat("a", 198) + ":443"}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	o.Domains = domains
	for _, kind := range []string{"certs", "issued", "failures"} {
		s := newState(o.StateDir, dev, o.Domains, o.CADirURL)
		ext := ".pem"
		if kind == "failures" {
			ext = ".json"
		}
		target := s.path(kind, ext)
		if err := os.MkdirAll(target, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := Run(context.Background(), dev, o); err == nil || !strings.Contains(err.Error(), "no certificate was ordered") || len(h.acme.orders) != 0 {
			t.Fatalf("didn't stop before order for %s: %v", kind, err)
		}
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := Run(context.Background(), dev, o); err != nil || !r.Renewed {
		t.Fatalf("first run: %+v %v", r, err)
	}
	h.now = h.now.Add(24 * time.Hour)
	if r, err := Run(context.Background(), dev, o); err != nil || r.Renewed || len(h.acme.orders) != 1 {
		t.Fatalf("second run: %+v %v orders=%v", r, err, h.acme.orders)
	}
}

func TestRunStartsSeparateHistoryFromAmbiguousLegacyState(t *testing.T) {
	for _, tc := range []struct {
		name, kind, ext string
		long, perName   bool
	}{
		{name: "installed", kind: "certs", ext: ".pem"},
		{name: "issued", kind: "issued", ext: ".pem"},
		{name: "pending", kind: "pending-verification", ext: ".pem"},
		{name: "failures", kind: "failures", ext: ".json"},
		{name: "per-domain", kind: "certs", ext: ".pem", perName: true},
		{name: "fitting historical PEM", kind: "issued", ext: ".pem", long: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeCSRDev{fakeDev: fakeDev{"fixture-provider", "fixture:443"}}
			h := newHarness(t, func() []byte { return dev.served })
			o := h.opts()
			if tc.long {
				dev.addr = strings.Repeat("a", 251-len(dev.Name())-len(o.Domains[0])-2)
			}
			st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
			oldKey := st.historicalKey
			if tc.perName {
				oldKey = o.Domains[0]
			}
			oldPath := filepath.Join(o.StateDir, tc.kind, oldKey+tc.ext)
			oldLeaf, data := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
			if tc.kind == "failures" {
				// A current backoff with a definite install refusal would
				// prevent a fresh start if read under the new identity.
				var err error
				data, err = json.Marshal(failures{
					Count: 3, Last: h.now, NextTry: h.now.Add(time.Hour),
					InstallFailed: true, InstallLeaf: leafFingerprint(oldLeaf),
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := writeFile(oldPath, data); err != nil {
				t.Fatal(err)
			}
			if r, err := Run(t.Context(), dev, o); err != nil || !r.Renewed {
				t.Fatalf("pre-existing ambiguous data blocked a clean fresh run: %+v %v", r, err)
			}
			if got, err := os.ReadFile(oldPath); err != nil || !bytes.Equal(got, data) {
				t.Fatal("legacy state was changed")
			}
			installed, issued := st.loadInstalled(), st.loadIssued()
			if installed == nil || issued == nil || !installed.Equal(issued) || installed.Equal(oldLeaf) {
				t.Fatal("canonical records did not contain the newly issued certificate")
			}
			if st.loadFailures() != nil || readLeaf(st.path("pending-verification", ".pem")) != nil {
				t.Fatal("ambiguous failure or pending record was carried forward")
			}
			if r, err := Run(t.Context(), dev, o); err != nil || r.Renewed || len(h.acme.orders) != 1 || dev.csrs != 1 || dev.imports != 1 {
				t.Fatalf("canonical renewal state did not prevent duplicate setup: %+v %v", r, err)
			}
		})
	}
}

func TestBoundedStatePreservesHistoricalExpiryClaim(t *testing.T) {
	dir := t.TempDir()
	dev := fakeDev{"ssh", strings.Repeat("a", 240) + ":443"}
	domains := []string{"broker.example.test"}
	cert, _ := leaf(t, t0, 90*24*time.Hour, domains[0])
	current := newState(dir, dev, domains, "")
	previous := &state{dir: dir, key: safeName(dev.Name() + "_" + dev.Address() + "_" + domains[0])}
	if current.key == previous.key || current.historicalKey != previous.key {
		t.Fatal("test needs a bounded identity")
	}
	if err := previous.claimExpiredRecovery(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if err := current.claimExpiredRecovery(context.Background(), cert); !errors.Is(err, errExpiryRecoveryUnavailable) {
		t.Fatalf("bounded state ignored the historical expiry claim: %v", err)
	}
}

func TestOpaqueStateChecksHistoricalClaimForExactLeaf(t *testing.T) {
	dir := t.TempDir()
	dev := fakeDev{"fixture-provider", "fixture:443"}
	domains := []string{"broker.example.test"}
	old, _ := leaf(t, t0, 90*24*time.Hour, domains[0])
	other, _ := leaf(t, t0, 90*24*time.Hour, domains[0])
	current := newState(dir, dev, domains, "")
	previous := &state{dir: dir, key: current.historicalKey}
	if err := previous.claimExpiredRecovery(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	if current.expiryRecoveryAvailable(old) || !errors.Is(current.claimExpiredRecovery(t.Context(), old), errExpiryRecoveryUnavailable) {
		t.Fatal("canonical key did not respect exact historical expiry claim")
	}
	if _, err := os.Lstat(current.expiryRecoveryPath(old)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("historical claim was copied")
	}
	if !current.expiryRecoveryAvailable(other) {
		t.Fatal("historical claim affected a different leaf")
	}
	if err := current.claimExpiredRecovery(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if current.expiryRecoveryAvailable(other) || !previous.expiryRecoveryAvailable(other) {
		t.Fatal("new claim did not remain scoped to the canonical identity")
	}
}
