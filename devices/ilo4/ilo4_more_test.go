package ilo4

// More tests for the ilo4 provider, added by the certpush maintainers on top
// of the contributed ones in ilo4_test.go: the RIBCL scripts must be
// well-formed XML with every value escaped (iLO 4 parses them as XML), and
// the error paths must give clear errors.

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

// ribclScript is enough of a RIBCL script to read back what certpush sent.
type ribclScript struct {
	XMLName xml.Name `xml:"RIBCL"`
	Version string   `xml:"VERSION,attr"`
	Login   struct {
		User     string `xml:"USER_LOGIN,attr"`
		Password string `xml:"PASSWORD,attr"`
		RibInfo  struct {
			Mode string `xml:"MODE,attr"`
			CSR  *struct {
				Fields []struct {
					XMLName xml.Name
					Value   string `xml:"VALUE,attr"`
				} `xml:",any"`
			} `xml:"CERTIFICATE_SIGNING_REQUEST"`
			Import *struct {
				Body string `xml:",chardata"`
			} `xml:"IMPORT_CERTIFICATE"`
			Reset *struct{} `xml:"RESET_RIB"`
		} `xml:"RIB_INFO"`
	} `xml:"LOGIN"`
}

func parseScript(t *testing.T, s string) ribclScript {
	t.Helper()
	var r ribclScript
	if err := xml.Unmarshal([]byte(s), &r); err != nil {
		t.Fatalf("script is not well-formed XML: %v\n%s", err, s)
	}
	return r
}

func newDevice(t *testing.T, url, user, pass string) *Device {
	t.Helper()
	d, err := New(Config{BaseURL: url, Username: user, Password: pass, Insecure: true,
		CSRWait: 10 * time.Second, PollEvery: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCSRScriptIsXMLWithEscapedValues(t *testing.T) {
	d := newDevice(t, "https://ilo.example.com", `ad"min`, `p&ss<'w>"d`)
	s := d.csrScript(certpush.CSRRequest{
		CommonName:   "ilo01.example.com",
		Country:      "US",
		Organization: `Smith & "Sons" <Ltd>`,
		OrgUnit:      "",
	})
	r := parseScript(t, s)
	if r.Login.User != `ad"min` || r.Login.Password != `p&ss<'w>"d` {
		t.Fatalf("login read back as %q / %q", r.Login.User, r.Login.Password)
	}
	if r.Login.RibInfo.Mode != "write" || r.Login.RibInfo.CSR == nil {
		t.Fatalf("no CERTIFICATE_SIGNING_REQUEST in write mode:\n%s", s)
	}
	got := map[string]string{}
	var order []string
	for _, f := range r.Login.RibInfo.CSR.Fields {
		got[f.XMLName.Local] = f.Value
		order = append(order, f.XMLName.Local)
	}
	want := map[string]string{"CSR_COUNTRY": "US", "CSR_ORGANIZATION": `Smith & "Sons" <Ltd>`, "CSR_COMMON_NAME": "ilo01.example.com"}
	if len(got) != len(want) {
		t.Fatalf("fields %v, want only %v (empty ones left out)", order, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestImportScriptIsXMLWithLeafAndReset(t *testing.T) {
	var body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_, _ = io.WriteString(w, `<RIBCL VERSION="2.23"><RESPONSE STATUS="0x0000" MESSAGE='fake: done'/></RIBCL>`)
	}))
	defer srv.Close()
	d := newDevice(t, srv.URL, "admin", `a&b`)
	if err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM + chainPEM)}); err != nil {
		t.Fatal(err)
	}
	r := parseScript(t, body)
	if r.Login.Password != "a&b" {
		t.Fatalf("password read back as %q", r.Login.Password)
	}
	imp := r.Login.RibInfo.Import
	if imp == nil || r.Login.RibInfo.Reset == nil {
		t.Fatalf("want IMPORT_CERTIFICATE and RESET_RIB:\n%s", body)
	}
	if !strings.Contains(imp.Body, "LEAF") || strings.Contains(imp.Body, "CHAIN") {
		t.Fatalf("import must carry the leaf only, got %q", imp.Body)
	}
	if strings.Index(body, "<IMPORT_CERTIFICATE>") > strings.Index(body, "<RESET_RIB/>") {
		t.Fatal("RESET_RIB must come after the import")
	}
}

func TestRIBCLErrors(t *testing.T) {
	cases := []struct {
		name   string
		status int
		reply  string
		want   string
	}{
		{"http error", http.StatusUnauthorized, "denied", "HTTP 401"},
		{"no RIBCL response", http.StatusOK, "<html>not ribcl</html>", "certificate import response unconfirmed"},
		{"second block fails", http.StatusOK,
			`<RESPONSE STATUS="0x0000" MESSAGE='fake: done'/><RESPONSE STATUS="0x0004" MESSAGE='fake: certificate refused'/>`,
			"certificate import/reset outcome unconfirmed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, c.reply)
			}))
			defer srv.Close()
			d := newDevice(t, srv.URL, "admin", "secret")
			err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM)})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatalf("error shows the password: %v", err)
			}
		})
	}
}

func TestImportSignedNeedsACertificate(t *testing.T) {
	d := newDevice(t, "https://ilo.example.com", "a", "b")
	if err := d.ImportSigned(context.Background(), certpush.Certificate{}); err == nil {
		t.Fatal("want an error for an empty certificate")
	}
}

func TestGenerateCSRStopsWhenContextEnds(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<RESPONSE STATUS="0x0088" MESSAGE='fake: still working'/>`)
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "a", Password: "b", Insecure: true,
		CSRWait: time.Minute, PollEvery: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = d.GenerateCSR(ctx, certpush.CSRRequest{CommonName: "ilo01.example.com"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("GenerateCSR kept polling after the context ended")
	}
}

func TestGenerateCSRNeedsACommonName(t *testing.T) {
	d := newDevice(t, "https://ilo.example.com", "a", "b")
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{}); err == nil {
		t.Fatal("want an error without a common name")
	}
}

func TestGenerateCSRAcceptsTheCommonNameAsAltName(t *testing.T) {
	f := &fakeILO{}
	d := newFake(t, f, "ilo01.example.com")
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{
		CommonName: "ilo01.example.com", AlternativeNames: []string{"ILO01.example.com", ""}})
	if err != nil || csrName(csr) != "ilo01.example.com" {
		t.Fatalf("csr %q, err %v", csrName(csr), err)
	}
}

func TestNewDefaultsAndBadURL(t *testing.T) {
	d, err := New(Config{BaseURL: "https://ilo.example.com/", Username: "a", Password: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if d.cfg.CSRWait != 10*time.Minute || d.cfg.PollEvery != 30*time.Second {
		t.Fatalf("defaults %s / %s", d.cfg.CSRWait, d.cfg.PollEvery)
	}
	if d.base.String() != "https://ilo.example.com" {
		t.Fatalf("base %s", d.base)
	}
	for _, u := range []string{"", "ilo.example.com", "://x", "http://ilo.example.com"} {
		if _, err := New(Config{BaseURL: u}); err == nil {
			t.Errorf("New(%q) should fail", u)
		}
	}
}

func TestConfigFromEnvInsecure(t *testing.T) {
	t.Setenv(EnvURL, "https://ilo.example.com")
	t.Setenv(EnvUsername, "a")
	t.Setenv(EnvPassword, "b")
	t.Setenv(EnvInsecure, "true")
	c, err := ConfigFromEnv()
	if err != nil || !c.Insecure {
		t.Fatalf("insecure not read: %+v %v", c, err)
	}
	t.Setenv(EnvInsecure, "maybe")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("want an error for a bad boolean")
	}
}

func TestCSRNameOfBadPEM(t *testing.T) {
	if csrName([]byte("nonsense")) != "" {
		t.Fatal("want empty name for non-PEM")
	}
	bad := "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"
	if csrName([]byte(bad)) != "" {
		t.Fatal("want empty name for a CSR that doesn't parse")
	}
}

func TestErrorsRedactThePassword(t *testing.T) {
	const pass = `s3cr&t"pw`
	cases := []struct {
		name   string
		status int
		reply  string
	}{
		{"http error echoes the body", http.StatusBadRequest, "bad request for PASSWORD=" + pass},
		{"http error echoes the escaped body", http.StatusBadRequest, `PASSWORD="s3cr&amp;t&quot;pw"`},
		{"RIBCL message echoes it", http.StatusOK, `<RESPONSE STATUS="0x0001" MESSAGE='fake: login refused for ` + pass + `'/>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, c.reply)
			}))
			defer srv.Close()
			d := newDevice(t, srv.URL, "admin", pass)
			err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM)})
			if err == nil {
				t.Fatal("want an error")
			}
			if strings.Contains(err.Error(), "s3cr") {
				t.Fatalf("password not redacted: %v", err)
			}
		})
	}
	// The CSR path redacts too.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<RESPONSE STATUS="0x0001" MESSAGE='fake: login refused for `+pass+`'/>`)
	}))
	defer srv.Close()
	d := newDevice(t, srv.URL, "admin", pass)
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ilo01.example.com"}); err == nil || strings.Contains(err.Error(), "s3cr") {
		t.Fatalf("CSR error not redacted: %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var elsewhere int
		other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			elsewhere++
			_, _ = io.WriteString(w, `<RESPONSE STATUS="0x0000" MESSAGE='fake: done'/>`)
		}))
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/ribcl", code)
		}))
		// The caller's own client follows redirects by default; the device
		// must not, and must not change the caller's client either.
		client := srv.Client()
		d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "secret", HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		err = d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM)})
		if err == nil || !strings.Contains(err.Error(), "redirect not followed") || !errors.Is(err, certpush.ErrOutcomeUnknown) {
			t.Fatalf("%d: err = %v, want an unconfirmed redirect", code, err)
		}
		if elsewhere != 0 {
			t.Fatalf("%d: the login was sent to the redirect target", code)
		}
		if client.CheckRedirect != nil {
			t.Fatal("the caller's client was changed")
		}
		srv.Close()
		other.Close()
	}
}
