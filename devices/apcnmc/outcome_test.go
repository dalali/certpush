package apcnmc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestImportReceiptDispositions(t *testing.T) {
	for _, tc := range []struct {
		name, reply      string
		unknown, refused bool
	}{
		{"confirmed", "E000: synthetic accepted", false, false},
		{"refused", "E102: fixture-private-response", false, true},
		{"embedded code", "receipt mentions E000 in arbitrary text", true, false},
		{"missing code", "fixture-private-response", true, false},
		{"conflicting codes", "E000: accepted\nE102: refused", true, false},
		{"duplicate codes", "E001: accepted\nE001: accepted", true, false},
		{"conflicting text", "E000: accepted\nCommand Not Found", true, false},
		{"unsupported code", "E900: unexpected", true, false},
		{"dropped", "\x00close", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakeNMC(t, tc.reply)
			d := dev(t, srv)
			d.cfg.Reboot = false
			input := fixtureCert(t)
			err := d.ImportSigned(t.Context(), input)
			var refusal interface{ DeviceRefused() }
			if errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.As(err, &refusal) != tc.refused || (err != nil) != (tc.unknown || tc.refused) {
				t.Fatalf("wrong import disposition: %v", err)
			}
			if got := srv.Lines(); len(got) != 1 || got[0] != "ssl cert -i /ssl/certpush.crt" {
				t.Fatal("import repeated or followed by another write")
			}
			assertSafeTree(t, err)
			if tc.unknown {
				if err = d.ImportSigned(t.Context(), input); err == nil || len(srv.Lines()) != 1 {
					t.Fatal("uncertain import allowed another write")
				}
			}
		})
	}
}

func assertSafeTree(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), "fixture-private-response") || strings.Contains(err.Error(), "fixture-private-secret") {
		t.Fatal("raw device/transport response leaked")
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertSafeTree(t, child)
		}
	case interface{ Unwrap() error }:
		assertSafeTree(t, e.Unwrap())
	}
}

func TestSCPUncertainStagingDoesNotImport(t *testing.T) {
	for _, stage := range []string{"header", "data", "cancel after header", "cancel before data", "initial refusal"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			srv := fakeNMC(t, "E000: synthetic accepted")
			switch stage {
			case "header":
				srv.SCPAfterHeader = func() bool { return false }
			case "data":
				srv.SCPAfterData = func() bool { return false }
			case "cancel after header":
				srv.SCPAfterHeader = func() bool { cancel(); return false }
			case "cancel before data":
				srv.SCPAfterHeader = func() bool { cancel(); return true }
			case "initial refusal":
				srv.RefuseSCP = "fixture-private-response"
			}
			d := dev(t, srv)
			input := fixtureCert(t)
			err := d.ImportSigned(ctx, input)
			unknown := stage != "initial refusal"
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != unknown || len(srv.Lines()) != 0 {
				t.Fatalf("uncertain staging imported certificate: %v", err)
			}
			if (stage == "cancel after header" || stage == "cancel before data") && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost cancellation marker; parent=%v (afterHeader is sole cancel caller before return) err=%v", ctx.Err(), err)
			}
			if stage == "data" {
				if got, ok := srv.File("/ssl/certpush.crt"); !ok || !bytes.Equal(got, input.CertPEM) {
					t.Fatal("fixture did not store staged file before losing ACK")
				}
			}
			if stage == "cancel before data" {
				if _, ok := srv.File("/ssl/certpush.crt"); ok {
					t.Fatal("known cancellation still sent stage payload")
				}
			}
			assertSafeTree(t, err)
			if unknown {
				if err = d.ImportSigned(t.Context(), input); err == nil || len(srv.Lines()) != 0 {
					t.Fatal("unsafe staging permitted a second import")
				}
			}
		})
	}
}

// Deliberately delay derived context notification while the caller's
// cancellation is already observable. Dial and the SCP timeout use separate
// children, and either a dropped SSH reply or buffered ACK can arrive first.
type delayedSCPContext struct {
	context.Context
	release <-chan struct{}
}

func (c delayedSCPContext) Value(any) any { return nil }
func (c delayedSCPContext) AfterFunc(f func()) func() bool {
	return context.AfterFunc(c.Context, func() {
		<-c.release
		f()
	})
}

func TestSCPParentCancellationBeforeChildNotification(t *testing.T) {
	for _, ack := range []bool{false, true} {
		t.Run(fmt.Sprintf("header_ack_%t", ack), func(t *testing.T) {
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			release := make(chan struct{})
			defer close(release)
			ctx := delayedSCPContext{Context: parent, release: release}
			srv := fakeNMC(t, "E000: synthetic accepted")
			var reached atomic.Bool
			srv.SCPAfterHeader = func() bool {
				reached.Store(true)
				cancel()
				return ack
			}
			d := dev(t, srv)
			input := fixtureCert(t)
			err := d.ImportSigned(ctx, input)
			_, staged := srv.File("/ssl/certpush.crt")
			if !reached.Load() || !errors.Is(parent.Err(), context.Canceled) || staged ||
				!errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) || len(srv.Lines()) != 0 {
				t.Fatalf("caller cancellation lost at staging boundary: reached=%t parent=%v staged=%t err=%v", reached.Load(), parent.Err(), staged, err)
			}
			assertSafeTree(t, err)
			if err = d.ImportSigned(t.Context(), input); err == nil || len(srv.Lines()) != 0 {
				t.Fatal("uncertain staging permitted a second import")
			}
		})
	}
}

func TestCancelAfterImportLine(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := fakeNMC(t, "E000: synthetic accepted")
	var received atomic.Bool
	srv.Shell = func(rw io.ReadWriter) {
		_, _ = io.WriteString(rw, "apc>")
		var line bytes.Buffer
		for {
			var b [1]byte
			if _, err := io.ReadFull(rw, b[:]); err != nil {
				return
			}
			line.WriteByte(b[0])
			if b[0] == '\n' {
				break
			}
		}
		received.Store(strings.HasPrefix(line.String(), "ssl cert -i "))
		cancel() // no complete terminal receipt follows the mutation
	}
	d := dev(t, srv)
	err := d.ImportSigned(ctx, fixtureCert(t))
	if !received.Load() || !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) {
		t.Fatalf("post-line cancellation lost: %v", err)
	}
	assertSafeTree(t, err)
}

func TestRejectedCSRNeverEnablesImport(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := certpush.CSRRequest{CommonName: "fixture.example.test", AlternativeNames: []string{"fixture.example.test", "127.0.0.1"}}
	valid := fixtureCSR(t, key, good)
	extraDNS := fixtureCSR(t, key, certpush.CSRRequest{CommonName: good.CommonName, AlternativeNames: []string{good.CommonName, "127.0.0.1", "unrequested.example.test"}})
	extraIP := fixtureCSR(t, key, certpush.CSRRequest{CommonName: good.CommonName, AlternativeNames: []string{good.CommonName, "127.0.0.1", "192.0.2.1"}})
	other := fixtureCSR(t, key, certpush.CSRRequest{CommonName: "wrong.example.test", AlternativeNames: good.AlternativeNames})
	missing := fixtureCSR(t, key, certpush.CSRRequest{CommonName: good.CommonName, AlternativeNames: []string{"fixture.example.test"}})
	block, _ := pem.Decode(valid)
	block.Bytes[len(block.Bytes)-1] ^= 1
	unsigned := pem.EncodeToMemory(block)
	dupDER, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{Type: []int{2, 5, 4, 3}, Value: "wrong.example.test"}, {Type: []int{2, 5, 4, 3}, Value: "fixture.example.test"}}},
		DNSNames: []string{"fixture.example.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}, key)
	if e != nil {
		t.Fatal(e)
	}
	duplicate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: dupDER})
	unexpectedDER, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: good.CommonName}, DNSNames: []string{good.CommonName}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, EmailAddresses: []string{"fixture@localhost"},
	}, key)
	if e != nil {
		t.Fatal(e)
	}
	unexpected := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: unexpectedDER})
	for _, tc := range []struct {
		name string
		csr  []byte
	}{
		{"wrong CN", other}, {"extra DNS", extraDNS}, {"extra IP", extraIP}, {"missing IP SAN", missing}, {"invalid signature", unsigned}, {"duplicate CN", duplicate}, {"unsupported SAN type", unexpected}, {"leading junk", append([]byte("junk\n"), valid...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakeNMC(t, "E000: synthetic accepted")
			srv.OnLine = func(line string) string {
				srv.SetFile("/ssl/certpush.csr", tc.csr)
				return "E000: synthetic accepted"
			}
			d := dev(t, srv)
			body, e := d.GenerateCSR(t.Context(), good)
			if len(body) != 0 || !errors.Is(e, certpush.ErrOutcomeUnknown) || len(srv.Lines()) != 1 {
				t.Fatalf("invalid CSR passed: %v", e)
			}
			if e = d.ImportSigned(t.Context(), fixtureCert(t)); e == nil || len(srv.Lines()) != 1 {
				t.Fatal("invalid CSR permitted import")
			}
			if _, ok := srv.File("/ssl/certpush.crt"); ok {
				t.Fatal("certificate file sent after invalid CSR")
			}
		})
	}
}

func fixtureLeafFor(t *testing.T, pub any, dns []string, ips []net.IP) certpush.Certificate {
	t.Helper()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "fixture.example.test"}, DNSNames: dns, IPAddresses: ips, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	if e != nil {
		t.Fatal(e)
	}
	return certpush.Certificate{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), ChainPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
}

func TestSignedCertificateMustMatchPendingCSR(t *testing.T) {
	srv := fakeNMC(t, "E000: synthetic accepted")
	d := dev(t, srv)
	d.cfg.Reboot = false
	csr, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: "fixture.example.test", AlternativeNames: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(csr)
	parsed, err := x509.ParseCertificateRequest(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []certpush.Certificate{
		fixtureLeafFor(t, &otherKey.PublicKey, parsed.DNSNames, parsed.IPAddresses),
		fixtureLeafFor(t, parsed.PublicKey, parsed.DNSNames, nil),
		fixtureLeafFor(t, parsed.PublicKey, append(append([]string{}, parsed.DNSNames...), "unrequested.example.test"), parsed.IPAddresses),
		fixtureLeafFor(t, parsed.PublicKey, parsed.DNSNames, append(append([]net.IP{}, parsed.IPAddresses...), net.IPv4(192, 0, 2, 1))),
	} {
		if err = d.ImportSigned(t.Context(), bad); err == nil || len(srv.Lines()) != 1 {
			t.Fatalf("mismatched signed key or SAN accepted: %v", err)
		}
		if _, ok := srv.File("/ssl/certpush.crt"); ok {
			t.Fatal("mismatched cert staged")
		}
	}
	leaf, err := testcert.SignCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: testcert.CSRCA()}); err != nil {
		t.Fatal(err)
	}
}

func TestImportRejectsHiddenMaterialBeforeSCP(t *testing.T) {
	srv := fakeNMC(t, "E000")
	d := dev(t, srv)
	good := fixtureCert(t)
	bad := append([]byte("-----BEGIN CERTIFICATE-----\n?\n-----END CERTIFICATE-----\n"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic-private-fixture")})...)
	bad = append(bad, good.CertPEM...)
	for _, input := range []certpush.Certificate{
		{CertPEM: good.CertPEM, KeyPEM: []byte("synthetic key")},
		{CertPEM: bad},
		{ChainPEM: good.CertPEM},
	} {
		if err := d.ImportSigned(t.Context(), input); err == nil || len(srv.Lines()) != 0 {
			t.Fatal("unsafe input reached card")
		}
		if _, ok := srv.File("/ssl/certpush.crt"); ok {
			t.Fatal("unsafe input staged")
		}
	}
}

func TestRebootLostAcknowledgementRequiresExactServedLeaf(t *testing.T) {
	for _, match := range []bool{true, false} {
		t.Run(fmt.Sprint(match), func(t *testing.T) {
			srv := fakeNMC(t, "E000: synthetic accepted")
			next := srv.OnLine
			srv.OnLine = func(line string) string {
				if line == "reboot -Y" {
					return "\x00close"
				}
				return next(line)
			}
			d := dev(t, srv)
			desired, close := fixtureServing(t, d)
			defer close()
			if !match {
				desired = fixtureCert(t)
				d.verifyWait = 150 * time.Millisecond
			}
			err := d.ImportSigned(t.Context(), desired)
			if (err == nil) != match || errors.Is(err, certpush.ErrOutcomeUnknown) == match || len(srv.Lines()) != 2 {
				t.Fatalf("wrong lost-reboot disposition: %v", err)
			}
			if !match {
				if err = d.ImportSigned(t.Context(), desired); err == nil || len(srv.Lines()) != 2 {
					t.Fatal("unverified activation allowed replay")
				}
			}
		})
	}
}

func TestLegacyRebootDoesNotConfirmRefusalMentioningYES(t *testing.T) {
	old := rebootWait
	rebootWait = 250 * time.Millisecond
	t.Cleanup(func() { rebootWait = old })
	srv := fakeNMC(t, "E000")
	next := srv.OnLine
	srv.OnLine = func(line string) string {
		switch line {
		case "reboot -Y":
			return "E102: unsupported option"
		case "reboot":
			return "E100: rejected, do not type YES:"
		default:
			return next(line)
		}
	}
	d := dev(t, srv)
	err := d.ImportSigned(t.Context(), fixtureCert(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || len(srv.Lines()) != 3 {
		t.Fatalf("ambiguous confirmation sent YES: %v", err)
	}
}

func TestUnsafeCSRArgumentsAndFilePaths(t *testing.T) {
	srv := fakeNMC(t, "E000")
	d := dev(t, srv)
	for _, cn := range []string{"fixture\nreboot", "-CN", "fixture\\value", "fixture\"value"} {
		if _, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: cn}); err == nil || len(srv.Lines()) != 0 {
			t.Fatal("unsafe CSR argument reached CLI")
		}
	}
	for _, name := range []string{"../fixture.csr", "-fixture.csr", "/ssl/bad path", "/ssl/../fixture", "/ssl/fixture;other"} {
		if _, err := New(Config{SSH: d.cfg.SSH, CSRFile: name}); err == nil {
			t.Fatal("unsafe remote path accepted")
		}
	}
}

func TestPrimaryMalformedCSRDoesNotFallbackToAnOldBareFile(t *testing.T) {
	srv := fakeNMC(t, "E000")
	_, old := testcert.Request(false, "fixture.example.test")
	srv.SetFile("certpush.csr", old)
	srv.SetFile("/ssl/certpush.csr", []byte("invalid synthetic CSR"))
	srv.OnLine = func(string) string { return "E000: synthetic acknowledged" }
	d := dev(t, srv)
	csr, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: "fixture.example.test"})
	if len(csr) != 0 || !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("malformed primary allowed stale fallback: %v", err)
	}
}

type shortSCPWriter struct{}

func (shortSCPWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }
func TestSCPShortWriteCannotConfirmTransfer(t *testing.T) {
	if err := writeSCP(shortSCPWriter{}, []byte{0, 1}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write lost: %v", err)
	}
}

func TestContradictoryRebootReceiptDoesNotConfirmActivation(t *testing.T) {
	srv := fakeNMC(t, "E000: synthetic accepted")
	next := srv.OnLine
	srv.OnLine = func(line string) string {
		if line == "reboot -Y" {
			return "E000: synthetic accepted\nCommand Not Found"
		}
		return next(line)
	}
	d := dev(t, srv)
	err := d.ImportSigned(t.Context(), fixtureCert(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || len(srv.Lines()) != 2 {
		t.Fatalf("contradictory reboot confirmed or replayed: %v", err)
	}
}

func TestWholeShellSetupAndCommandHaveTypedDeadline(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			srv := fakeNMC(t, "E000")
			var command atomic.Bool
			srv.Shell = func(rw io.ReadWriter) {
				if after {
					_, _ = io.WriteString(rw, "apc>")
					var line bytes.Buffer
					for {
						var b [1]byte
						if _, e := io.ReadFull(rw, b[:]); e != nil {
							return
						}
						line.WriteByte(b[0])
						if b[0] == '\n' {
							break
						}
					}
					command.Store(strings.HasPrefix(line.String(), "ssl csr "))
				}
				_, _ = io.Copy(io.Discard, rw) // never emit the expected complete prompt
			}
			d := dev(t, srv)
			d.cfg.Timeout = 750 * time.Millisecond
			now := time.Now()
			csr, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: "fixture.example.test"})
			if len(csr) != 0 || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, certpush.ErrOutcomeUnknown) != after || command.Load() != after || time.Since(now) > 4*time.Second {
				t.Fatalf("wrong shell timeout/dispatch: %v", err)
			}
		})
	}
}
