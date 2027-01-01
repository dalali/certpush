package paloalto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// Only one complete envelope that says everything once may decide whether a
// change or a job worked.
func TestWhichEnvelopesCount(t *testing.T) {
	const ok = `<response status="success" code="20"><msg>done</msg><result><job><id>1</id></job></result></response>`
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"plain":                       {ok, true},
		"declaration and comments":    {`<?xml version="1.0"?>` + "\n<!-- a -->" + ok + "<!-- b -->\n", true},
		"other attributes":            {`<response status="success" took="1"/>`, true},
		"nothing":                     {"", false},
		"text before":                 {"x" + ok, false},
		"text after":                  {ok + "x", false},
		"document type before":        {"<!DOCTYPE response>" + ok, false},
		"another envelope":            {ok + ok, false},
		"broken markup after":         {ok + "<", false},
		"another root":                {`<answer status="success"/>`, false},
		"root with a namespace":       {`<response xmlns="urn:x" status="success"/>`, false},
		"status twice":                {`<response status="error" status="success"/>`, false},
		"status with a namespace":     {`<response xmlns:x="urn:x" x:status="success"/>`, false},
		"message twice":               {`<response status="success"><msg/><msg/></response>`, false},
		"result twice":                {`<response status="success"><result/><result/></response>`, false},
		"message with a namespace":    {`<response status="success"><msg xmlns="urn:x">a</msg></response>`, false},
		"result with a namespace":     {`<response status="success"><result xmlns="urn:x"/></response>`, false},
		"job with a namespace":        {`<response status="success"><result><job xmlns="urn:x"/></result></response>`, false},
		"a field with an attribute":   {`<response status="success"><result><job><id x="1">1</id></job></result></response>`, false},
		"a field inside a field":      {`<response status="success"><result><job><id><id>1</id></id></job></result></response>`, false},
		"cut off in a field":          {`<response status="success"><result><job><id>1`, false},
		"cut off after the beginning": {`<response status="success">`, false},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := decodeResponse([]byte(c.body))
			if (err == nil) != c.want {
				t.Fatalf("taken should be %t: %v", c.want, err)
			}
			if err == nil && r.Status != "success" {
				t.Errorf("status %q", r.Status)
			}
			if err != nil && r.Status != "" {
				t.Errorf("an answer that doesn't count has the status %q", r.Status)
			}
		})
	}
}

func TestSecretsLeaveEveryError(t *testing.T) {
	const secret = "a b/c"
	for name, err := range map[string]error{
		"in the address":  &url.Error{Op: "Post", URL: "https://192.0.2.1/?p=" + url.QueryEscape(secret), Err: io.EOF},
		"in the cause":    &url.Error{Op: "Post", URL: "https://192.0.2.1/", Err: errors.New("sent " + url.PathEscape(secret))},
		"in another kind": errors.New("sent " + secret),
	} {
		got := redactErr(err, "", secret)
		for _, form := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret)} {
			if strings.Contains(got.Error(), form) {
				t.Errorf("%s: still there: %v", name, got)
			}
		}
	}
	if err := redactErr(&url.Error{Op: "Post", URL: "https://192.0.2.1/?p=a+b%2Fc", Err: io.EOF}, secret); !errors.Is(err, io.EOF) {
		t.Errorf("the cause is lost: %v", err)
	}
	if err := redactErr(io.EOF, secret); err != io.EOF {
		t.Errorf("an error without a secret became %v", err)
	}
	if redactErr(nil, secret) != nil {
		t.Error("no error became one")
	}
}

func TestKeysForTheImport(t *testing.T) {
	block := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }
	pkcs8 := func(key any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := encryptKey(block("PRIVATE KEY", pkcs8(ec)), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(enc)
	//lint:ignore SA1019 the format that the import takes
	der, err := x509.DecryptPEMBlock(b, []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	if back, err := x509.ParseECPrivateKey(der); err != nil || b.Type != "EC PRIVATE KEY" || !back.Equal(ec) {
		t.Errorf("an elliptic curve key came back as %q: %v", b.Type, err)
	}
	d, err := New(Config{BaseURL: "https://192.0.2.1", APIKey: "k", CertName: "web", HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("%s %s was sent", r.Method, r.URL.Path)
		return nil, errors.New("no requests here")
	})}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "paloalto" {
		t.Errorf("named %q", d.Name())
	}
	for name, key := range map[string][]byte{
		"none":             nil,
		"no PEM":           []byte("x"),
		"a broken key":     block("PRIVATE KEY", []byte("x")),
		"another kind":     block("PRIVATE KEY", pkcs8(ed)),
		"an encrypted one": block("ENCRYPTED PRIVATE KEY", []byte("x")),
	} {
		if err := d.Install(t.Context(), certpush.Certificate{KeyPEM: key}); err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "key") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := New(Config{APIKey: "k", CertName: "web"}); err == nil {
		t.Error("no address is accepted")
	}
}

// Without a commit the run ends after the import, and nothing is active.
func TestWithoutACommit(t *testing.T) {
	srv, f := newFake(t, "PA-VM")
	d, err := New(Config{BaseURL: srv.URL, APIKey: "k", CertName: "web", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	cert, key := testcert.SelfSigned("fw01.example.com")
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: cert, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if len(f.ops) != 1 || f.ops[0] != "import keypair web" {
		t.Errorf("sent %v", f.ops)
	}
}
