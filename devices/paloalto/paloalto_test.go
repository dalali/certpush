package paloalto

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestImportSetProfileCommit(t *testing.T) {
	var uploaded string
	var pass string
	var ops []string
	jobPolls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-PAN-KEY") != "k" {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `<response status="error"><msg><line>Invalid credentials.</line></msg></response>`)
			return
		}
		q := r.URL.Query()
		if q.Get("type") == "import" {
			f, _, _ := r.FormFile("file")
			b, _ := io.ReadAll(f)
			uploaded, pass = string(b), q.Get("passphrase")
			ops = append(ops, "import "+q.Get("category")+" "+q.Get("certificate-name"))
			_, _ = io.WriteString(w, `<response status="success"><msg><line>Successfully imported certpush into candidate configuration</line></msg></response>`)
			return
		}
		_ = r.ParseForm()
		switch r.PostForm.Get("type") {
		case "config":
			ops = append(ops, "set "+r.PostForm.Get("xpath")+" "+r.PostForm.Get("element"))
			_, _ = io.WriteString(w, `<response status="success" code="20"><msg>command succeeded</msg></response>`)
		case "commit":
			ops = append(ops, "commit")
			_, _ = io.WriteString(w, `<response status="success" code="19"><result><msg><line>Commit job enqueued with jobid 17</line></msg><job>17</job></result></response>`)
		case "op":
			jobPolls++
			st := "ACT"
			if jobPolls > 1 {
				st = "FIN"
			}
			_, _ = io.WriteString(w, `<response status="success"><result><job><id>17</id><status>`+st+`</status><result>OK</result></job></result></response>`)
		}
	}))
	defer srv.Close()
	leaf, key := testcert.SelfSigned("fw01.example.com")
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", TLSProfile: "mgmt-tls", Commit: true, Insecure: true, pollEvery: time.Millisecond})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	want := "import keypair certpush|set /config/shared/ssl-tls-service-profile/entry[@name='mgmt-tls'] <certificate>certpush</certificate>|commit"
	if strings.Join(ops, "|") != want {
		t.Fatalf("ops %v", ops)
	}
	// The uploaded key must be encrypted, and decrypt with the passphrase sent.
	rest := []byte(uploaded)
	var found bool
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "EC PRIVATE KEY" {
			found = true
			if !x509.IsEncryptedPEMBlock(b) { //nolint:staticcheck
				t.Fatal("key not encrypted")
			}
			der, err := x509.DecryptPEMBlock(b, []byte(pass)) //nolint:staticcheck
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x509.ParseECPrivateKey(der); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !found || jobPolls != 2 {
		t.Fatalf("key found %v polls %d", found, jobPolls)
	}
}

func TestEncryptPKCS8RSA(t *testing.T) {
	// PKCS#8 keys (what lego writes for RSA) are converted to PKCS#1.
	_, ecKey := testcert.SelfSigned("x")
	b, _ := pem.Decode(ecKey)
	k, _ := x509.ParseECPrivateKey(b.Bytes)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	out, err := encryptKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), "p")
	if err != nil || !strings.Contains(string(out), "EC PRIVATE KEY") || !strings.Contains(string(out), "AES-256-CBC") {
		t.Fatalf("%s %v", out, err)
	}
}

func TestErrorMessage(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<response status="error"><msg><line>Import of certpush failed. Private key does not match certificate.</line></msg></response>`)
	}))
	defer srv.Close()
	leaf, key := testcert.SelfSigned("fw")
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", Insecure: true})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("got %v", err)
	}
}
