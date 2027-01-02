package ome

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

// build makes the device from the settings.
func build() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	d, err := New(cfg)
	if err != nil {
		return nil, err
	}
	d.settle = 1200 * time.Millisecond
	return d, nil
}

func fromEnv(t *testing.T) certpush.Device {
	t.Helper()
	d, err := build()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFullScript(t *testing.T) {
	for _, variant := range []string{"pem", "json"} {
		t.Run(variant, func(t *testing.T) {
			s := devtest.Script{
				Name:    "ome",
				Options: fakedev.Options{Variant: variant},
				Build:   fromEnv,
				Chain:   1,
				RSAOnly: true,
				Failures: []devtest.Failure{
					{Name: "wrong password", Env: map[string]string{"CERTPUSH_OME_PASSWORD": "wrong-secret"}, Want: "generate CSR: HTTP 401"},
					{Name: "no signing request", Fault: "csr", Want: "generate CSR: HTTP 400"},
					{Name: "a name is missing in the signing request", Fault: "csr-names", Want: "do not match the request"},
					{Name: "an error beside the signing request", Fault: "csr-error", Want: "invalid PEM CSR response"},
					{Name: "no signing request in the answer", Fault: "csr-strange", Want: "invalid PEM CSR response"},
					{Name: "upload refused", Fault: "import", Want: "upload certificate: HTTP 400"},
					{Name: "upload lost", Fault: "import-lost", Want: "the new certificate isn't served"},
					{Name: "another signing request in between", Fault: "others", Want: "outcome unknown: HTTP 500"},
					{Name: "certificate for another request", Cert: devtest.AnotherRequest, Want: "do not match the appliance CSR"},
				},
			}
			if variant != "pem" {
				s.CancelAfter = []time.Duration{0}
				s.Failures = s.Failures[2:4]
			}
			s.Run(t)
		})
	}
}

// The web server can restart before it has answered the upload. What it serves
// then is the answer.
func TestUploadAnswerLost(t *testing.T) {
	devtest.Start(t, "ome", fakedev.Options{Faults: []string{"import-cut"}})
	d := fromEnv(t)
	c, err := devtest.InstallCSR(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
}

// What a request or a certificate may hold, tried one at a time. Each refusal
// has to be a definite one that leaves the old certificate in use, and the
// run after all of them works.
func TestWhatTheApplianceTakes(t *testing.T) {
	devtest.Start(t, "ome", fakedev.Options{JobTime: 20 * time.Millisecond, Faults: []string{"picky"}})
	d := fromEnv(t)
	first, err := renewFor(t, d, certpush.CSRRequest{CommonName: devtest.Domain}, nil)
	if err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, first)
	stays := func(t *testing.T, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want an error with %q, got %v", want, err)
		}
		if got := devtest.Now(t, d); !bytes.Equal(got.Raw, leafOf(t, first).Raw) {
			t.Fatal("the certificate in use changed")
		}
	}
	names := func(n ...string) certpush.CSRRequest {
		return certpush.CSRRequest{CommonName: n[0], AlternativeNames: n}
	}
	for _, c := range []struct {
		name    string
		request certpush.CSRRequest
		want    string
	}{
		{"a wildcard", names("*.example.com"), "generate CSR: HTTP 400"},
		{"a sign in the company's name", certpush.CSRRequest{CommonName: devtest.Domain, Organization: "Example & Sons"}, "generate CSR: HTTP 400"},
		{"an umlaut in the city", certpush.CSRRequest{CommonName: devtest.Domain, City: "Köln"}, "generate CSR: HTTP 400"},
		{"a slash in the state", certpush.CSRRequest{CommonName: devtest.Domain, State: "North/South"}, "generate CSR: HTTP 400"},
		{"a company's name of 65 characters", certpush.CSRRequest{CommonName: devtest.Domain, Organization: strings.Repeat("a", 65)}, "generate CSR: HTTP 400"},
		{"five names", names("a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"), "at most four SANs"},
		{"an empty name", names(devtest.Domain, ""), "invalid requested SAN"},
		{"a space in the common name", certpush.CSRRequest{CommonName: "a b"}, "valid common name"},
		{"a country of three letters", certpush.CSRRequest{CommonName: devtest.Domain, Country: "USA"}, "two-letter code"},
		{"an elliptic curve key", certpush.CSRRequest{CommonName: devtest.Domain, KeyAlgorithm: "EC"}, "only RSA"},
		{"a key of 3072 bits", certpush.CSRRequest{CommonName: devtest.Domain, KeyBitLength: 3072}, "2048 or 4096"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := d.(certpush.CSRDevice).GenerateCSR(t.Context(), c.request)
			stays(t, err, c.want)
			if errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Error("a refusal reads as an open end: ", err)
			}
		})
	}
	for _, c := range []struct {
		name   string
		change func(*x509.Certificate)
	}{
		{"no usage", func(c *x509.Certificate) { c.KeyUsage = 0 }},
		{"for signatures only", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }},
		{"no subject", func(c *x509.Certificate) { c.Subject = pkix.Name{} }},
	} {
		t.Run("a certificate with "+c.name, func(t *testing.T) {
			err := renewWith(t, d, c.change)
			stays(t, err, "upload certificate: HTTP 400")
			if errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Error("a refusal reads as an open end: ", err)
			}
		})
	}
	for _, r := range []certpush.CSRRequest{
		{CommonName: devtest.Domain}, // is its own only name then
		{CommonName: devtest.Domain, KeyBitLength: 4096},
		{CommonName: devtest.Domain, Country: "de", City: "St. Example, North-West", Organization: strings.Repeat("a", 64)},
		{CommonName: "a.example.com", AlternativeNames: []string{"a.example.com", "b.example.com", "192.0.2.7", "2001:db8::7"}},
	} {
		if c, err := renewFor(t, d, r, nil); err != nil {
			t.Errorf("%+v: %v", r, err)
		} else {
			devtest.Serves(t, d, c)
		}
	}
}

// A CA may leave out the subject and key encipherment: that alone is no
// reason for certpush to stop.
func TestACertificateWithoutSubject(t *testing.T) {
	devtest.Start(t, "ome", fakedev.Options{})
	d := fromEnv(t)
	c, err := renewFor(t, d, certpush.CSRRequest{CommonName: devtest.Domain}, func(c *x509.Certificate) {
		c.Subject, c.KeyUsage = pkix.Name{}, x509.KeyUsageDigitalSignature
	})
	if err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
}

// A page that comes back for the upload says nothing, whatever its type is
// called: the served certificate decides, and the upload isn't sent again.
func TestPageInsteadOfAnAnswer(t *testing.T) {
	for _, kind := range []string{"", "text/plain", "text/html"} {
		for _, taken := range []bool{false, true} {
			t.Run(fmt.Sprintf("%q, taken %v", kind, taken), func(t *testing.T) {
				devtest.Start(t, "ome", fakedev.Options{})
				d := fromEnv(t).(*Device)
				first, err := renewFor(t, d, certpush.CSRRequest{CommonName: devtest.Domain}, nil)
				if err != nil {
					t.Fatal(err)
				}
				devtest.Serves(t, d, first)
				real, uploads := d.client.Transport, 0
				d.client.Transport = uploadTransport(func(r *http.Request) (*http.Response, error) {
					if !strings.HasSuffix(r.URL.Path, "UploadCertificate") {
						return real.RoundTrip(r)
					}
					uploads++
					if taken {
						resp, err := real.RoundTrip(r)
						if err != nil {
							return nil, err
						}
						resp.Body.Close()
					}
					h := http.Header{}
					if kind != "" {
						h.Set("Content-Type", kind)
					}
					return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader("<p>fake: please log in</p>"))}, nil
				})
				csr, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: devtest.Domain})
				if err != nil {
					t.Fatal(err)
				}
				next := sign(t, csr, nil)
				err = d.ImportSigned(t.Context(), next)
				if taken && err != nil || !taken && !errors.Is(err, certpush.ErrOutcomeUnknown) {
					t.Fatalf("got %v", err)
				}
				if uploads != 1 {
					t.Errorf("%d uploads", uploads)
				}
				want := first
				if taken {
					want = next
				}
				devtest.Serves(t, d, want)
			})
		}
	}
}

// Only the newest request's certificate fits, in whichever run it was made,
// and the one in use can be uploaded again.
func TestOlderRequests(t *testing.T) {
	devtest.Start(t, "ome", fakedev.Options{})
	d := fromEnv(t).(certpush.CSRDevice)
	older, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: devtest.Domain})
	if err != nil {
		t.Fatal(err)
	}
	c, err := devtest.InstallCSR(fromEnv(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
	if err := d.ImportSigned(t.Context(), sign(t, older, nil)); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatal("the older request's certificate: ", err)
	}
	devtest.Serves(t, d, c)
	// Nor does it fit after many more requests.
	for range 9 {
		if _, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: devtest.Domain}); err != nil {
			t.Fatal(err)
		}
		if err := fromEnv(t).(certpush.CSRDevice).ImportSigned(t.Context(), sign(t, older, nil)); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatal("the oldest request's certificate: ", err)
		}
	}
	if c, err = devtest.InstallCSR(fromEnv(t), nil); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, c)
	again := fromEnv(t).(certpush.CSRDevice)
	for range 2 {
		if err := again.ImportSigned(t.Context(), c); err != nil {
			t.Fatal("the same certificate again: ", err)
		}
		devtest.Serves(t, d, c)
	}
}

// An expired certificate, or one for another name, is taken, and then no run
// can trust the appliance any more. That has to be said before anything is
// asked of it.
func TestUntrustedAfterwards(t *testing.T) {
	for name, change := range map[string]func(*x509.Certificate){
		"expired": func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = c.NotBefore.Add(-time.Hour), time.Now().Add(-time.Minute)
		},
		"not valid yet": func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) },
		"for another name": func(c *x509.Certificate) {
			c.Subject.CommonName, c.DNSNames, c.IPAddresses = "x.example.org", []string{"x.example.org"}, nil
		},
		"from an unknown CA": nil,
	} {
		t.Run(name, func(t *testing.T) {
			devtest.Start(t, "ome", fakedev.Options{})
			d := fromEnv(t).(*Device)
			csr, err := d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: "localhost"})
			if err != nil {
				t.Fatal(err)
			}
			c := sign(t, csr, change)
			d.pending = nil // as in "certpush import", a run of its own
			if err := d.ImportSigned(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			devtest.Serves(t, d, c)
			_, err = devtest.InstallCSR(fromEnv(t), nil)
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "trust") {
				t.Fatal("the next run: ", err)
			}
			devtest.Serves(t, d, c)
		})
	}
}

// A web page that comes back in place of an answer says nothing about the
// upload, which went through here.
func TestPageForAnAnswer(t *testing.T) {
	e := devtest.Start(t, "ome", fakedev.Options{})
	d := fromEnv(t)
	e.SpoilStepAt("POST /api/ApplicationService/Actions/ApplicationService.UploadCertificate", fakedev.Strange)
	c, err := devtest.InstallCSR(d, nil)
	if err != nil || e.Spoiled() == "" {
		t.Fatal(err, e.Spoiled())
	}
	devtest.Serves(t, d, c)
}

// Settings that can't work are refused before any connection, without telling
// what they are.
func TestSettingsRefused(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("no certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, want string
		change     func(*Config)
	}{
		{"no user", "username and password", func(c *Config) { c.Username = "" }},
		{"no password", "username and password", func(c *Config) { c.Password = "" }},
		{"a colon in the user", "username and password", func(c *Config) { c.Username = "fixture-private:x" }},
		{"no such CA file", "cannot read CA file", func(c *Config) { c.CAFile = filepath.Join(dir, "fixture-private.pem") }},
		{"an empty CA file", "no valid certificates", func(c *Config) { c.CAFile = empty }},
	} {
		cfg := Config{BaseURL: "https://ome.example.com", Username: "someone", Password: "fixture-private"}
		c.change(&cfg)
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "fixture-private") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	d, err := New(Config{BaseURL: "https://ome.example.com", Username: "someone", Password: "x"})
	if err != nil || d.Address() != "ome.example.com:443" {
		t.Errorf("address %v, %v", d, err)
	}
}

// What can't be a certificate for this appliance never reaches it.
func TestUploadsRefusedHere(t *testing.T) {
	log := new(bytes.Buffer)
	e := devtest.Start(t, "ome", fakedev.Options{Log: log})
	d := fromEnv(t).(certpush.CSRDevice)
	leaf, chain, key := testcert.Issued(true, devtest.Domain)
	ec, _, _ := testcert.Issued(false, devtest.Domain)
	for _, c := range []struct {
		name, want string
		cert       certpush.Certificate
	}{
		{"with a key", "keys are not uploaded", certpush.Certificate{CertPEM: leaf, KeyPEM: key}},
		{"larger than 64 KB", "too large", certpush.Certificate{CertPEM: leaf, ChainPEM: bytes.Repeat(chain, 1+maxPEM/len(chain))}},
		{"a chain alone", "expected a leaf", certpush.Certificate{ChainPEM: chain}},
		{"a CA's", "invalid leaf", certpush.Certificate{CertPEM: testcert.CSRCA()}},
		{"an elliptic curve key", "RSA key", certpush.Certificate{CertPEM: ec}},
	} {
		if err := d.ImportSigned(t.Context(), c.cert); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	e.Close()
	if log.Len() != 0 {
		t.Errorf("something was asked of the appliance: %s", log)
	}
}

func leafOf(t *testing.T, c certpush.Certificate) *x509.Certificate {
	t.Helper()
	leaf, err := certpush.LeafFromPEM(c.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// sign is signed with the usages that a certificate for an RSA key has.
func sign(t *testing.T, csr []byte, change func(*x509.Certificate)) certpush.Certificate {
	return signed(t, csr, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		if change != nil {
			change(c)
		}
	})
}

func renewFor(t *testing.T, d certpush.Device, r certpush.CSRRequest, change func(*x509.Certificate)) (certpush.Certificate, error) {
	t.Helper()
	// No chain of trust from here on: that is the factory certificate's.
	d.(*Device).client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	csr, err := d.(certpush.CSRDevice).GenerateCSR(t.Context(), r)
	if err != nil {
		return certpush.Certificate{}, err
	}
	c := sign(t, csr, change)
	return c, d.(certpush.CSRDevice).ImportSigned(t.Context(), c)
}

func renewWith(t *testing.T, d certpush.Device, change func(*x509.Certificate)) error {
	t.Helper()
	_, err := renewFor(t, d, certpush.CSRRequest{CommonName: devtest.Domain}, change)
	return err
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "ome", Options: fakedev.Options{JobTime: 20 * time.Millisecond}, Build: build, With: []string{"import", "import-cut"}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "ome", Build: build, RSAOnly: true, LeafOnly: true, Trust: "CERTPUSH_OME_CA_FILE"}.Run(t)
}
