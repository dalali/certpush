package ilo4

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/dalali/certpush"
)

type ribclTransport func(*http.Request) (*http.Response, error)

func (f ribclTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func receiptDevice(t *testing.T, f ribclTransport) *Device {
	t.Helper()
	d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture", Password: "fixture-private", HTTPClient: &http.Client{Transport: f}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestILO4MutationReceipts(t *testing.T) {
	for _, tc := range []struct {
		name, body       string
		status           int
		unknown, success bool
	}{
		{"complete success", `<RIBCL><RESPONSE STATUS="0x0000" MESSAGE="fixture"/></RIBCL><INFORM>fixture reset</INFORM>`, 200, false, true},
		{"complete refusal", `<RESPONSE STATUS="0x0001" MESSAGE="fixture-private"/>`, 200, false, false},
		{"partial success prefix", `<RESPONSE STATUS="0x0000" MESSAGE="fixture"`, 200, true, false},
		{"truncated wrapper", `<RIBCL><RESPONSE STATUS="0x0000"/>`, 200, true, false},
		{"duplicate status", `<RESPONSE STATUS="0x0001" STATUS="0x0000"/>`, 200, true, false},
		{"wrong container", `<html><RESPONSE STATUS="0x0000"/></html>`, 200, true, false},
		{"namespaced status", `<x:RESPONSE xmlns:x="urn:fixture" STATUS="0x0000"/>`, 200, true, false},
		{"contradictory phases", `<RESPONSE STATUS="0x0000"/><RESPONSE STATUS="0x0004"/>`, 200, true, false},
		{"pending not import success", `<RESPONSE STATUS="0x0088"/>`, 200, true, false},
		{"no receipt", "fixture-private", 200, true, false},
		{"HTTP refusal", "fixture-private", 403, false, false},
		{"HTTP refusal with success", `<RESPONSE STATUS="0x0000"/>`, 403, true, false},
		{"HTTP redirect without receipt", "fixture-private", 307, true, false},
		{"HTTP request timeout", "fixture-private", 408, true, false},
		{"HTTP rate limit", "fixture-private", 429, true, false},
		{"HTTP redirect with pending", `<RESPONSE STATUS="0x0088"/>`, 307, true, false},
		{"HTTP server failure", "fixture-private", 503, true, false},
		{"HTTP no content", "", 204, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			d := receiptDevice(t, func(r *http.Request) (*http.Response, error) {
				n++
				defer r.Body.Close()
				if r.GetBody != nil {
					t.Error("RIBCL write is replayable")
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			err := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM)})
			if n != 1 || (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || err != nil && strings.Contains(err.Error(), "fixture-private") {
				t.Fatalf("unexpected disposition %v, %d requests", err, n)
			}
		})
	}
}

func TestILO4TruncatedSuccessfulReceiptRemainsUnknown(t *testing.T) {
	n := 0
	d := receiptDevice(t, func(r *http.Request) (*http.Response, error) {
		n++
		defer r.Body.Close()
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(io.MultiReader(strings.NewReader(`<RESPONSE STATUS="0x0000"/>`), iotest.ErrReader(io.ErrUnexpectedEOF)))}, nil
	})
	err := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM)})
	if n != 1 || !errors.Is(err, io.ErrUnexpectedEOF) || !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("partial response: %v, %d", err, n)
	}
}

func TestILO4PreCanceledAndTransportLoss(t *testing.T) {
	for _, pre := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		n := 0
		cause := errors.New("fixture-private")
		d := receiptDevice(t, func(r *http.Request) (*http.Response, error) { n++; defer r.Body.Close(); return nil, cause })
		if pre {
			cancel()
		}
		err := d.ImportSigned(ctx, certpush.Certificate{CertPEM: []byte(leafPEM)})
		cancel()
		if pre {
			if n != 0 || !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("pre-dispatch %v, %d", err, n)
			}
		} else if n != 1 || !errors.Is(err, cause) || !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), cause.Error()) {
			t.Fatalf("lost response %v, %d", err, n)
		}
	}
}

func TestILO4MalformedCSRDoesNotReplay(t *testing.T) {
	csr := makeCSR(t, "ilo01.example.com")
	bad, _ := pem.Decode([]byte(csr))
	bad.Bytes[len(bad.Bytes)-1] ^= 1
	badCSR := string(pem.EncodeToMemory(bad))
	stale, _ := pem.Decode([]byte(makeCSR(t, "stale.example.com")))
	stale.Bytes[len(stale.Bytes)-1] ^= 1
	badStaleCSR := string(pem.EncodeToMemory(stale))

	for _, tc := range []struct {
		name, body string
		request    certpush.CSRRequest
	}{
		{"no CSR", `<RESPONSE STATUS="0x0000"/>`, certpush.CSRRequest{CommonName: "ilo01.example.com"}},
		{"split CSR by inform", `<RESPONSE STATUS="0x0000"/>` + strings.Replace(csr, "\n", "\n<INFORM>fixture</INFORM>\n", 1), certpush.CSRRequest{CommonName: "ilo01.example.com"}},
		{"split CSR by response", `<RESPONSE STATUS="0x0000"/>` + strings.Replace(csr, "\n", "\n<RESPONSE STATUS=\"0x0000\"/>\n", 1), certpush.CSRRequest{CommonName: "ilo01.example.com"}},
		{"invalid signature", `<RESPONSE STATUS="0x0000"/><CERTIFICATE_SIGNING_REQUEST>` + badCSR + `</CERTIFICATE_SIGNING_REQUEST>`, certpush.CSRRequest{CommonName: "ilo01.example.com"}},
		{"stale name invalid signature", `<RESPONSE STATUS="0x0000"/><CERTIFICATE_SIGNING_REQUEST>` + badStaleCSR + `</CERTIFICATE_SIGNING_REQUEST>`, certpush.CSRRequest{CommonName: "ilo01.example.com"}},
		{"malformed first PEM", `<RESPONSE STATUS="0x0000"/><CERTIFICATE_SIGNING_REQUEST>-----BEGIN CERTIFICATE REQUEST-----\nfixture\n-----END CERTIFICATE REQUEST-----\n` + csr + `</CERTIFICATE_SIGNING_REQUEST>`, certpush.CSRRequest{CommonName: "ilo01.example.com"}},
		{"duplicate CSR", `<RESPONSE STATUS="0x0000"/><CERTIFICATE_SIGNING_REQUEST>` + csr + `</CERTIFICATE_SIGNING_REQUEST><CERTIFICATE_SIGNING_REQUEST>` + csr + `</CERTIFICATE_SIGNING_REQUEST>`, certpush.CSRRequest{CommonName: "ilo01.example.com"}},
		{"same CN wrong requested subject", `<RESPONSE STATUS="0x0000"/><CERTIFICATE_SIGNING_REQUEST>` + csr + `</CERTIFICATE_SIGNING_REQUEST>`, certpush.CSRRequest{CommonName: "ilo01.example.com", Organization: "fixture-company"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			d := receiptDevice(t, func(r *http.Request) (*http.Response, error) {
				n++
				defer r.Body.Close()
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			result, err := d.GenerateCSR(t.Context(), tc.request)
			if n != 1 || len(result) != 0 || !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("uncertain CSR result %v after %d requests", err, n)
			}
		})
	}
}

func TestILO4CSRRejectsOtherGeneralName(t *testing.T) {
	const cn = "ilo01.example.com"
	// Generate a valid signed synthetic CSR with a SAN that Go's
	// convenience fields may ignore.
	oid, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	value, err := asn1.MarshalWithParams("fixture", "utf8")
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value})
	if err != nil {
		t.Fatal(err)
	}
	other, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: append(oid, explicit...)})
	if err != nil {
		t.Fatal(err)
	}
	dns, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(cn)})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, names := range [][]byte{other, append(append([]byte{}, dns...), other...)} {
		seq, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: names})
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: seq}}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = x509.ParseCertificateRequest(der); err != nil {
			t.Fatalf("invalid fixture CSR: %v", err)
		}
		csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
		if matchingCSR(csr, certpush.CSRRequest{CommonName: cn}) {
			t.Fatal("otherName SAN accepted")
		}
	}
}
