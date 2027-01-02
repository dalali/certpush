package fortimanager

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// A receipt counts only when it is one object that answers this request, and
// says everything once.
func TestWhichReceiptsCount(t *testing.T) {
	const ok = `{"id":7,"result":[{"status":{"code":0},"url":"/a/b"}]}`
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"plain":                  {ok, true},
		"no first slash":         {strings.Replace(ok, `"/a/b"`, `"a/b"`, 1), true},
		"no error":               {strings.Replace(ok, `"id"`, `"error":null,"id"`, 1), true},
		"nothing":                {"", false},
		"a list":                 {"[" + ok + "]", false},
		"text after":             {ok + "x", false},
		"cut off":                {ok[:len(ok)-1], false},
		"cut off in a value":     {ok[:20], false},
		"not text":               {"{\"id\":\"\xff\"}", false},
		"another request":        {strings.Replace(ok, "7", "8", 1), false},
		"no request":             {strings.Replace(ok, `"id":7,`, "", 1), false},
		"an error":               {strings.Replace(ok, `"id"`, `"error":{"code":1},"id"`, 1), false},
		"another path":           {strings.Replace(ok, "/a/b", "/a/c", 1), false},
		"no result":              {`{"id":7,"result":[]}`, false},
		"a result that is text":  {`{"id":7,"result":["ok"]}`, false},
		"two results":            {`{"id":7,"result":[{"status":{"code":0},"url":"/a/b"},{"status":{"code":0},"url":"/a/b"}]}`, false},
		"no code":                {`{"id":7,"result":[{"status":{},"url":"/a/b"}]}`, false},
		"a code that is text":    {`{"id":7,"result":[{"status":{"code":"0"},"url":"/a/b"}]}`, false},
		"the code twice":         {`{"id":7,"result":[{"status":{"code":1,"code":0},"url":"/a/b"}]}`, false},
		"the code in two cases":  {`{"id":7,"result":[{"status":{"code":1,"Code":0},"url":"/a/b"}]}`, false},
		"the status as a number": {`{"id":7,"result":[{"status":0,"url":"/a/b"}]}`, false},
	} {
		r, err := parseRPCReceipt([]byte(c.body), 7, "/a/b")
		if (err == nil) != c.want || r.code != 0 {
			t.Errorf("%s: taken should be %t: %v", name, c.want, err)
		}
	}
}

// What is left of an error says what kind it was, and nothing else.
func TestCausesKeepTheirKind(t *testing.T) {
	const private = "private-host.example.test"
	for name, c := range map[string]struct {
		err  error
		kept func(error) bool
	}{
		"no such host": {&net.DNSError{Err: private, Name: private, IsNotFound: true}, func(err error) bool {
			var dns *net.DNSError
			return errors.As(err, &dns) && dns.IsNotFound && dns.Name == ""
		}},
		"slow name server": {&net.DNSError{Err: private, IsTimeout: true}, func(err error) bool { return errors.Is(err, context.DeadlineExceeded) }},
		"cut":              {io.ErrUnexpectedEOF, func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) && errors.Is(err, errDropped) }},
		"anything else": {errors.New(private), func(err error) bool {
			var op *net.OpError
			return errors.As(err, &op)
		}},
	} {
		err := rpcCause(c.err)
		if !c.kept(err) || strings.Contains(err.Error(), private) {
			t.Errorf("%s became %v", name, err)
		}
	}
	if rpcCause(nil) != nil {
		t.Error("no error became one")
	}
}

// An answer that is shorter than it says may have lost the part that matters.
func TestShortAnswerLeavesTheOutcomeOpen(t *testing.T) {
	cert, key := testcert.SelfSigned("fm.example.test")
	d, calls := rpcFixture(t, func(in input) (*http.Response, error) {
		r := rpcFixtureHTTP(http.StatusOK, rpcFixtureReply(in, 0))
		if in.Method == "add" {
			r.ContentLength = 1000
		}
		return r, nil
	})
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: cert, KeyPEM: key})
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("after %v: %v", *calls, err)
	}
	// It was sent once, and nothing that changes the device came after it.
	at := slices.Index(*calls, "add")
	if at < 0 || slices.ContainsFunc((*calls)[at+1:], func(method string) bool { return method != "get" }) {
		t.Errorf("sent %v", *calls)
	}
}

func TestFilesThatCantBeUsed(t *testing.T) {
	d, calls := rpcFixture(t, func(input) (*http.Response, error) { return nil, errors.New("asked") })
	cert, key := testcert.SelfSigned("fm.example.test")
	big := make([]byte, 1<<20+1)
	chain, caKey := testcert.CSRCA(), key
	for name, c := range map[string]certpush.Certificate{
		"a certificate that is too large": {CertPEM: big, KeyPEM: key},
		"a chain that is too large":       {CertPEM: cert, ChainPEM: big, KeyPEM: key},
		"a key that is too large":         {CertPEM: cert, KeyPEM: big},
		"no PEM":                          {CertPEM: []byte("x"), KeyPEM: key},
		"text before the certificate":     {CertPEM: append([]byte("x\n"), cert...), KeyPEM: key},
		"a key of another certificate":    {CertPEM: chain, KeyPEM: caKey},
		"no issuer as the chain":          {CertPEM: cert, ChainPEM: cert, KeyPEM: key},
		"a key as the chain":              {CertPEM: cert, ChainPEM: key, KeyPEM: key},
		"another CA's certificate":        {CertPEM: cert, ChainPEM: chain, KeyPEM: key},
	} {
		if err := d.Install(t.Context(), c); err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("sent %v", *calls)
	}
}

func TestManagementCAFile(t *testing.T) {
	file := t.TempDir() + "/ca.pem"
	c := Config{BaseURL: "https://192.0.2.1", Token: "t", CAFile: file, AllowLeafOnly: true}
	if _, err := New(c); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("no file: %v", err)
	}
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(c); err == nil || !strings.Contains(err.Error(), "cannot load") {
		t.Errorf("no certificate in it: %v", err)
	}
	if err := os.WriteFile(file, testcert.CSRCA(), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "fortimanager" {
		t.Errorf("named %q", d.Name())
	}
}
