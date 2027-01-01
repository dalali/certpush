package netapp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// Each answer before the switch that isn't what certpush needs ends the run
// before the web services change.
func TestAnswersThatEndTheRunEarly(t *testing.T) {
	const version, one = `{"version":{"full":"fake","generation":9,"major":13}}`, `{"records":[{"uuid":"u1","name":"n"}]}`
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	for name, c := range map[string]struct {
		answers map[string]string // by "METHOD path", or the status alone
		svm     string
		want    string // in the error, or "" for a run that works
	}{
		"another generation":       {map[string]string{"GET /api/cluster": `{"version":{"full":"fake 10","generation":10,"major":1}}`}, "", "unsupported ONTAP version"},
		"SVMs can't be read":       {map[string]string{"GET /api/svm/svms": "403"}, "svm1", "look up SVM"},
		"no such SVM":              {map[string]string{"GET /api/svm/svms": `{"records":[]}`}, "svm1", "not found"},
		"an SVM without its UUID":  {map[string]string{"GET /api/svm/svms": `{"records":[{"name":"svm1"}]}`}, "svm1", "not found"},
		"certificates unreadable":  {map[string]string{"GET /api/security/certificates": "503"}, "", "list certificates"},
		"installed, but no record": {map[string]string{"POST /api/security/certificates": `{}`}, "", "does not list it"},
		"installed and looked up":  {map[string]string{"POST /api/security/certificates": `{}`, "named": one}, "", ""},
		"installed, then no list":  {map[string]string{"POST /api/security/certificates": `{}`, "named": "503"}, "", "could not read its UUID"},
	} {
		t.Run(name, func(t *testing.T) {
			switched := ""
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, known := c.answers[r.Method+" "+r.URL.Path]
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/security/certificates" && r.URL.Query().Get("name") != "":
					if body, known = c.answers["named"]; !known {
						body = `{"records":[]}`
					}
				case known:
				case r.Method == http.MethodPatch:
					b, _ := io.ReadAll(r.Body)
					switched, body = string(b), `{}`
				case r.URL.Path == "/api/cluster/web":
					body = `{"certificate":{"uuid":"old"}}`
					if switched != "" {
						body = `{"certificate":{"uuid":"u1"}}`
					}
				case r.URL.Path == "/api/cluster":
					body = version
				case r.Method == http.MethodPost:
					body = one
				default:
					body = `{"records":[]}`
				}
				if code := map[string]int{"403": 403, "503": 503}[body]; code != 0 {
					w.WriteHeader(code)
					return
				}
				_, _ = io.WriteString(w, body)
			}))
			defer srv.Close()
			verify := ""
			if c.svm != "" {
				verify = "svm.example.com"
			}
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", SVM: c.svm, VerifyAddr: verify, Insecure: true, JobTimeout: 2 * time.Second, pollEvery: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if c.want == "" {
				if err != nil || !strings.Contains(switched, "u1") {
					t.Errorf("switched to %q: %v", switched, err)
				}
				return
			}
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v", err)
			}
			if switched != "" {
				t.Error("the web services were switched")
			}
		})
	}
}

// noRequests fails the test at the first request, and sends none.
type noRequests struct{ t *testing.T }

func (n noRequests) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("%s %s was sent", r.Method, r.URL.Path)
	return nil, errors.New("no requests here")
}

// What can't be used is refused before the first request.
func TestFilesThatCantBeUsed(t *testing.T) {
	d, err := New(Config{BaseURL: "https://192.0.2.1", Username: "admin", Password: "pw", HTTPClient: &http.Client{Transport: noRequests{t}}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "netapp" {
		t.Errorf("named %q", d.Name())
	}
	block := func(kind, der string) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: []byte(der)}) }
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	for name, c := range map[string]struct {
		cert certpush.Certificate
		want string
	}{
		"no certificate":        {certpush.Certificate{CertPEM: key, KeyPEM: key}, "no PEM certificate"},
		"a broken certificate":  {certpush.Certificate{CertPEM: block("CERTIFICATE", "x"), KeyPEM: key}, "x509"},
		"a broken chain":        {certpush.Certificate{CertPEM: leaf, ChainPEM: block("CERTIFICATE", "x"), KeyPEM: key}, "last certificate"},
		"no names":              {certpush.Certificate{CertPEM: nameless(t), KeyPEM: key}, "neither a common name"},
		"a key that isn't PEM":  {certpush.Certificate{CertPEM: leaf, KeyPEM: []byte("x")}, "not PEM"},
		"a broken PKCS #8 key":  {certpush.Certificate{CertPEM: leaf, KeyPEM: block("PRIVATE KEY", "x")}, "parse private key"},
		"a broken PKCS #1 key":  {certpush.Certificate{CertPEM: leaf, KeyPEM: block("RSA PRIVATE KEY", "x")}, "parse private key"},
		"a broken SEC 1 key":    {certpush.Certificate{CertPEM: leaf, KeyPEM: block("EC PRIVATE KEY", "x")}, "parse private key"},
		"a key with a password": {certpush.Certificate{CertPEM: leaf, KeyPEM: block("ENCRYPTED PRIVATE KEY", "x")}, "encrypted keys"},
	} {
		if err := d.Install(t.Context(), c.cert); err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := commonName([]byte("x")); err == nil {
		t.Error("text has a common name")
	}
	for name, c := range map[string]Config{
		"no address":  {Username: "admin", Password: "pw"},
		"no user":     {BaseURL: "https://192.0.2.1", Password: "pw"},
		"no password": {BaseURL: "https://192.0.2.1", Username: "admin"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

// nameless is a certificate that is for nobody.
func nameless(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"fixture"}}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
