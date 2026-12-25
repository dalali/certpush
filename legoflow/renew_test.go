package legoflow

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/certificate"
)

var t0 = time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)

// leaf makes a certificate valid from notBefore for lifetime, with an
// authority key ID like a CA-issued certificate has.
func leaf(t *testing.T, notBefore time.Time, lifetime time.Duration, names ...string) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: names[0]},
		DNSNames:       names,
		NotBefore:      notBefore,
		NotAfter:       notBefore.Add(lifetime),
		AuthorityKeyId: []byte{1, 2, 3, 4, 5, 6, 7, 8},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func window(start, end time.Time) renewalInfoFunc {
	return func(*x509.Certificate) (*certificate.RenewalInfoResponse, error) {
		return &certificate.RenewalInfoResponse{RenewalInfoResponse: acme.RenewalInfoResponse{
			SuggestedWindow: acme.Window{Start: start, End: end},
		}}, nil
	}
}

func noARI(*x509.Certificate) (*certificate.RenewalInfoResponse, error) {
	return nil, api.ErrNoARI
}

func TestDecideWithoutCurrentCertificate(t *testing.T) {
	d := decide(t0, nil, []string{"bmc.example.com"}, noARI, false)
	if !d.Renew {
		t.Fatalf("want renew, got %+v", d)
	}
}

func TestDecideNamesChanged(t *testing.T) {
	c, _ := leaf(t, t0.Add(-24*time.Hour), 64*24*time.Hour, "bmc.example.com")
	d := decide(t0, c, []string{"bmc.example.com", "bmc2.example.com"}, noARI, false)
	if !d.Renew || !strings.Contains(d.Reason, "bmc2.example.com") {
		t.Fatalf("want renew for missing name, got %+v", d)
	}
}

func TestDecideExpired(t *testing.T) {
	c, _ := leaf(t, t0.Add(-70*24*time.Hour), 64*24*time.Hour, "bmc.example.com")
	if d := decide(t0, c, []string{"bmc.example.com"}, noARI, false); !d.Renew {
		t.Fatalf("want renew for expired cert, got %+v", d)
	}
}

func TestDecideARIAsksForEarlyRenewal(t *testing.T) {
	// Fresh certificate, but the CA's window is already open, as it is
	// when the CA plans to revoke it.
	c, _ := leaf(t, t0.Add(-2*24*time.Hour), 64*24*time.Hour, "bmc.example.com")
	d := decide(t0, c, []string{"bmc.example.com"}, window(t0.Add(-time.Hour), t0.Add(-time.Minute)), false)
	if !d.Renew {
		t.Fatalf("want renew when the ARI window is open, got %+v", d)
	}
	want, err := certificate.MakeARICertID(c)
	if err != nil {
		t.Fatal(err)
	}
	if d.ReplacesCertID != want {
		t.Fatalf("ReplacesCertID = %q, want %q", d.ReplacesCertID, want)
	}
}

func TestDecideARIWindowInFuture(t *testing.T) {
	// Even past two thirds of its life, the CA's renewal info decides.
	c, _ := leaf(t, t0.Add(-50*24*time.Hour), 64*24*time.Hour, "bmc.example.com")
	d := decide(t0, c, []string{"bmc.example.com"}, window(t0.Add(48*time.Hour), t0.Add(72*time.Hour)), false)
	if d.Renew || !strings.Contains(d.Reason, "not due") {
		t.Fatalf("want no renewal before the ARI window, got %+v", d)
	}
}

func TestDecideFallbackWithoutARI(t *testing.T) {
	life := 64 * 24 * time.Hour
	fresh, _ := leaf(t, t0.Add(-30*24*time.Hour), life, "bmc.example.com")
	if d := decide(t0, fresh, []string{"bmc.example.com"}, noARI, false); d.Renew {
		t.Fatalf("30 days into 64: want not due, got %+v", d)
	}
	old, _ := leaf(t, t0.Add(-50*24*time.Hour), life, "bmc.example.com")
	if d := decide(t0, old, []string{"bmc.example.com"}, noARI, false); !d.Renew {
		t.Fatalf("50 days into 64: want due, got %+v", d)
	}
	// A failing renewal info endpoint falls back the same way.
	failing := func(*x509.Certificate) (*certificate.RenewalInfoResponse, error) { return nil, errors.New("timeout") }
	if d := decide(t0, old, []string{"bmc.example.com"}, failing, false); !d.Renew {
		t.Fatalf("ARI error: want the lifetime rule, got %+v", d)
	}
}

func TestDecideShortLivedUsesHalf(t *testing.T) {
	life := 6 * 24 * time.Hour
	c, _ := leaf(t, t0.Add(-3*24*time.Hour-time.Minute), life, "bmc.example.com")
	if d := decide(t0, c, []string{"bmc.example.com"}, noARI, false); !d.Renew {
		t.Fatalf("half of a 6-day cert used: want due, got %+v", d)
	}
}

func TestPickCurrent(t *testing.T) {
	domains := []string{"bmc.example.com"}
	ca := newTestCA(t)
	stored, _ := ca.issue(t, t0, 64*24*time.Hour, "bmc.example.com")
	other, _ := ca.issue(t, t0, 64*24*time.Hour, "bmc.example.com")
	factory, _ := leaf(t, t0, 3650*24*time.Hour, "idrac-ABC123")
	// A self-signed or private-CA certificate that does carry the name, as
	// Proxmox's pve-ssl.pem or a VMCA certificate does.
	selfSigned, _ := leaf(t, t0, 730*24*time.Hour, "bmc.example.com")
	now := t0.Add(time.Hour)

	if c, _ := pickCurrent(stored, nil, errors.New("refused"), domains, ca.pool, now, false); c != stored {
		t.Fatal("device unreachable: want the stored certificate")
	}
	if c, _ := pickCurrent(stored, []*x509.Certificate{stored}, nil, domains, ca.pool, now, false); c != stored {
		t.Fatal("device serves the stored certificate: want it")
	}
	if c, _ := pickCurrent(stored, []*x509.Certificate{other}, nil, domains, ca.pool, now, false); c != other {
		t.Fatal("device serves another trusted certificate for the name: want what it serves")
	}
	c, why := pickCurrent(stored, []*x509.Certificate{factory}, nil, domains, ca.pool, now, false)
	if c != nil || why == "" {
		t.Fatalf("device reset to its factory certificate: want renewal with a reason, got %v %q", c, why)
	}
	c, why = pickCurrent(nil, []*x509.Certificate{selfSigned}, nil, domains, ca.pool, now, false)
	if c != nil || !strings.Contains(why, "no trusted CA") {
		t.Fatalf("first run against a self-signed certificate with the right name: want renewal, got %v %q", c, why)
	}
	if c, _ := pickCurrent(nil, []*x509.Certificate{other}, nil, domains, ca.pool, now, false); c != other {
		t.Fatal("first run against a trusted certificate: want it as current")
	}
}

func TestDecideExtraNames(t *testing.T) {
	c, _ := leaf(t, t0.Add(-24*time.Hour), 64*24*time.Hour, "a.example.com", "old.example.com")
	d := decide(t0, c, []string{"A.example.com"}, noARI, false)
	if !d.Renew || !strings.Contains(d.Reason, "old.example.com") {
		t.Fatalf("want renew when a name was dropped, got %+v", d)
	}
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	domains := []string{"*.lab.example.com"}
	st := newState(dir, fakeDev{name: "ssh", addr: "10.0.0.5:443"}, domains, "")
	if st.loadInstalled() != nil || st.loadIssued() != nil {
		t.Fatal("empty state dir: want nothing stored")
	}
	c, p := leaf(t, t0, 64*24*time.Hour, "*.lab.example.com")
	if err := st.saveInstalled(p); err != nil {
		t.Fatal(err)
	}
	if got := st.loadInstalled(); got == nil || !got.Equal(c) {
		t.Fatal("installed certificate didn't round-trip")
	}
	if strings.ContainsAny(st.key, "/:*") {
		t.Fatalf("state key %q has unsafe characters", st.key)
	}
	// An HA pair shares the name but not the state.
	peer := newState(dir, fakeDev{name: "ssh", addr: "10.0.0.6:443"}, domains, "")
	if peer.loadInstalled() != nil {
		t.Fatal("second device with the same name sees the first one's certificate")
	}
}

func TestStateReadsLegacyFile(t *testing.T) {
	dir := t.TempDir()
	c, p := leaf(t, t0, 64*24*time.Hour, "bmc.example.com")
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "certs", "bmc.example.com.pem"), p, 0o600); err != nil {
		t.Fatal(err)
	}
	st := newState(dir, fakeDev{name: "idrac", addr: "bmc:443"}, []string{"bmc.example.com"}, "")
	if got := st.loadInstalled(); got == nil || !got.Equal(c) {
		t.Fatal("want the certificate an older version recorded")
	}
}

func TestDecideCSRDeviceMayAddNames(t *testing.T) {
	// A BMC that adds its own host name to the CSR.
	c, _ := leaf(t, t0.Add(-24*time.Hour), 64*24*time.Hour, "idrac.example.com", "bmc01.example.com")
	if d := decide(t0, c, []string{"idrac.example.com"}, noARI, true); d.Renew {
		t.Fatalf("CSR device: a name the device added must not trigger renewal, got %+v", d)
	}
}

func TestUrgent(t *testing.T) {
	c, _ := leaf(t, t0.Add(-80*24*time.Hour), 90*24*time.Hour, "a.example.com") // 10 days left
	if urgent(t0, c, nil, Decision{}) {
		t.Fatal("10 days left of 90: not urgent")
	}
	if !urgent(t0.Add(8*24*time.Hour), c, nil, Decision{}) {
		t.Fatal("2 days left: urgent")
	}
	if !urgent(t0, c, nil, Decision{ReplacesCertID: "x"}) {
		t.Fatal("the CA asked for a renewal: urgent")
	}
	older, _ := leaf(t, t0.Add(-100*24*time.Hour), 90*24*time.Hour, "a.example.com")
	if !urgent(t0, c, older, Decision{ReplacesCertID: "x"}) {
		t.Fatal("the CA asked for a renewal, nothing issued since: urgent")
	}
	newer, _ := leaf(t, t0.Add(-24*time.Hour), 90*24*time.Hour, "a.example.com")
	if urgent(t0, c, newer, Decision{ReplacesCertID: "x"}) {
		t.Fatal("the CA asked for a renewal, a replacement was issued since: not urgent")
	}
	short, _ := leaf(t, t0.Add(-5*24*time.Hour), 6*24*time.Hour, "a.example.com") // 1 of 6 days left
	if !urgent(t0, short, nil, Decision{}) {
		t.Fatal("6-day certificate with a day left: urgent")
	}
	if urgent(t0, nil, nil, Decision{}) {
		t.Fatal("nothing served: not urgent")
	}
}
