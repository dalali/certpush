package legoflow

import (
	"context"
	"errors"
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

func TestStateFittingHistoricalNames(t *testing.T) {
	dir := t.TempDir()
	domains := []string{"example.test"}
	suffix := "_" + domains[0]
	for _, n := range []int{30, 250, 251} {
		addr := strings.Repeat("a", n-len("ssh_")-len(suffix))
		s := newState(dir, fakeDev{"ssh", addr}, domains, "")
		historic := safeName("ssh_" + addr + suffix)
		if n <= 250 && s.key != historic {
			t.Fatalf("fitting name changed at %d", n)
		}
		ca := newState(dir, fakeDev{"ssh", "host:443"}, domains, "https://ca.example.test/directory")
		if !strings.HasPrefix(ca.key, "ssh_host_443_example.test_ca-") {
			t.Fatalf("custom short name changed: %s", ca.key)
		}
		want, buf := leaf(t, t0, 90*24*time.Hour, domains[0])
		for _, kind := range []string{"certs", "issued"} {
			if err := writeFile(filepath.Join(dir, kind, historic+".pem"), buf); err != nil {
				t.Fatal(err)
			}
		}
		if got, same := s.loadInstalled(), s.loadIssued(); got == nil || same == nil || !got.Equal(want) || !same.Equal(want) {
			t.Fatalf("historical records lost at %d", n)
		}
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

func TestRunReconcilesHistoricalIssuedState(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", ""}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	dev.addr = strings.Repeat("a", 251-len("ssh__")-len(o.Domains[0]))
	s := newState(o.StateDir, dev, o.Domains, o.CADirURL)
	historic := filepath.Join(o.StateDir, "issued", s.historicalKey+".pem")
	if len(filepath.Base(historic)) != 255 {
		t.Fatal("test did not hit the historical edge")
	}
	want, cert := leaf(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
	dev.served = cert // Deliberately not trusted by the harness.
	if err := writeFile(historic, cert); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(s.path("issued", ".pem"), []byte("unusable primary PEM")); err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), dev, o)
	if err != nil || r.Renewed || len(h.acme.orders) != 0 {
		t.Fatalf("historical issued reconciliation: %+v %v; orders=%v", r, err, h.acme.orders)
	}
	got := readLeaf(s.path("certs", ".pem"))
	if got == nil || !got.Equal(want) {
		t.Fatal("reconciliation did not save the installed certificate under the bounded name")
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
