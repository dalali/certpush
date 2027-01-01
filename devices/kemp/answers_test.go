package kemp

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
)

func TestTrustErrors(t *testing.T) { devtest.TrustErrors(t, safeKempTrust) }

// Only one complete answer that says once that it worked may count as a
// confirmed upload.
func TestWhichReceiptsConfirm(t *testing.T) {
	const ok = `<Response stat="200" code="ok"><Success>done</Success></Response>`
	for name, c := range map[string]struct {
		receipt string
		valid   bool
	}{
		"plain":                       {ok, true},
		"declaration":                 {`<?xml version="1.0" encoding="ISO-8859-1"?>` + "\n" + ok + "\n", true},
		"comments around":             {`<!-- a -->` + ok + `<!-- b -->`, true},
		"comments inside":             {`<Response stat="200" code="ok"><!-- a --><Success><!-- b --></Success></Response>`, true},
		"other attributes":            {`<Response stat="200" code="ok" took="1"><Success/></Response>`, true},
		"spaces inside":               {"<Response stat=\"200\" code=\"ok\">\n <Success/>\n</Response>", true},
		"nothing":                     {"", false},
		"another root":                {`<Answer stat="200" code="ok"><Success/></Answer>`, false},
		"root with a namespace":       {`<Response xmlns="urn:x" stat="200" code="ok"><Success/></Response>`, false},
		"attribute twice":             {`<Response stat="200" code="fail" code="ok"><Success/></Response>`, false},
		"attribute with a namespace":  {`<Response xmlns:x="urn:x" x:stat="200" code="ok"><Success/></Response>`, false},
		"text in the answer":          {`<Response stat="200" code="ok">but<Success/></Response>`, false},
		"result with a namespace":     {`<Response stat="200" code="ok"><Success xmlns="urn:x"/></Response>`, false},
		"success twice":               {`<Response stat="200" code="ok"><Success/><Success/></Response>`, false},
		"error twice":                 {`<Response stat="200" code="ok"><Error/><Error/></Response>`, false},
		"another result":              {`<Response stat="200" code="ok"><Success/><Later/></Response>`, false},
		"result in a result":          {`<Response stat="200" code="ok"><Success><Error/></Success></Response>`, false},
		"instruction in the answer":   {`<Response stat="200" code="ok"><?x y?><Success/></Response>`, false},
		"text before":                 {`x` + ok, false},
		"text after":                  {ok + `x`, false},
		"another answer after":        {ok + ok, false},
		"broken markup after":         {ok + `<`, false},
		"another instruction before":  {`<?x y?>` + ok, false},
		"document type before":        {`<!DOCTYPE Response>` + ok, false},
		"cut off after the beginning": {`<Response stat="200" code="ok">`, false},
		"cut off in the result":       {`<Response stat="200" code="ok"><Success>do`, false},
	} {
		t.Run(name, func(t *testing.T) {
			r, valid := decodeWriteReceipt([]byte(c.receipt))
			if valid != c.valid {
				t.Fatalf("valid is %t, want %t", valid, c.valid)
			}
			if valid && (r.stat != "200" || r.code != "ok" || !r.success || r.refusal) {
				t.Errorf("read as %+v", r)
			}
		})
	}
}

// The same for what certpush reads: one status, one success, nothing else.
func TestWhichAnswersCountAsRead(t *testing.T) {
	const ok = `<Response stat="200" code="ok"><Success><Data/></Success></Response>`
	for name, c := range map[string]struct {
		answer string
		ok     bool
	}{
		"plain":                      {ok, true},
		"comment after":              {ok + `<!-- a -->`, true},
		"nothing":                    {"", false},
		"refused":                    {`<Response stat="200" code="fail"><Error>no</Error></Response>`, false},
		"success twice":              {`<Response stat="200" code="ok"><Success/><Success/></Response>`, false},
		"success with a namespace":   {`<Response stat="200" code="ok"><Success xmlns="urn:x"/></Response>`, false},
		"root with a namespace":      {`<Response xmlns="urn:x" stat="200" code="ok"><Success/></Response>`, false},
		"empty error beside success": {`<Response stat="200" code="ok"><Success/><Error/></Response>`, false},
		"status twice":               {`<Response stat="500" stat="200" code="ok"><Success/></Response>`, false},
		"status with a namespace":    {`<Response xmlns:x="urn:x" x:stat="200" stat="200" code="ok"><Success/></Response>`, false},
		"text after":                 {ok + `x`, false},
		"another answer after":       {ok + ok, false},
		"broken markup after":        {ok + `<`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var r result
			if got := readAnswer([]byte(c.answer), &r); got != c.ok {
				t.Errorf("read: %t, want %t", got, c.ok)
			}
		})
	}
	for _, broken := range []string{"", "<Response", `<Response stat="200" code="ok"><Success/>`} {
		if uniqueReadEnvelope([]byte(broken)) {
			t.Errorf("%q counts as a complete answer", broken)
		}
	}
	if root := rootOf([]byte("no markup")); root.Name.Local != "" {
		t.Errorf("text without markup has the root %q", root.Name.Local)
	}
}

// What is left of a failed connection's error still says what kind it was,
// and no longer names the host or the address.
func TestConnectionErrorsKeepTheirKind(t *testing.T) {
	const private = "private-host.example.com"
	for name, c := range map[string]struct {
		err  error
		kept func(error) bool
	}{
		"no such host": {&net.DNSError{Err: private, Name: private, IsNotFound: true}, func(err error) bool {
			var dns *net.DNSError
			return errors.As(err, &dns) && dns.IsNotFound && dns.Name == ""
		}},
		"slow name server": {&net.DNSError{Err: private, Name: private, IsTimeout: true}, func(err error) bool {
			var n net.Error
			return errors.As(err, &n) && n.Timeout()
		}},
		"timeout": {slow{private}, func(err error) bool {
			var n net.Error
			return errors.As(err, &n) && n.Timeout()
		}},
		"reset": {&net.OpError{Op: "read", Err: syscall.ECONNRESET}, func(err error) bool { return errors.Is(err, syscall.ECONNRESET) }},
		"cut":   {io.ErrUnexpectedEOF, func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		"other": {errors.New(private), func(err error) bool { return err != nil }},
	} {
		t.Run(name, func(t *testing.T) {
			err := safeKempTransport(&url.Error{Op: "Post", URL: "https://" + private, Err: c.err})
			if !c.kept(err) {
				t.Errorf("lost its kind: %v", err)
			}
			if strings.Contains(err.Error(), private) {
				t.Error("names the host")
			}
		})
	}
}

type slow struct{ text string }

func (s slow) Error() string { return s.text }
func (slow) Timeout() bool   { return true }
func (slow) Temporary() bool { return true }

func TestSettings(t *testing.T) {
	good := Config{BaseURL: "https://192.0.2.1", APIKey: "k", CertName: "web", HTTPSAddr: "192.0.2.2:443"}
	d, err := New(good)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "kemp" || d.Address() != good.HTTPSAddr {
		t.Errorf("named %q at %q", d.Name(), d.Address())
	}
	for name, spoil := range map[string]func(*Config){
		"no address":                  func(c *Config) { c.BaseURL = "" },
		"no scheme":                   func(c *Config) { c.BaseURL = "192.0.2.1" },
		"no login":                    func(c *Config) { c.APIKey = "" },
		"a user without a password":   func(c *Config) { c.APIKey, c.Username = "", "u" },
		"no certificate name":         func(c *Config) { c.CertName = "" },
		"a path as certificate name":  func(c *Config) { c.CertName = "../web" },
		"no virtual service to check": func(c *Config) { c.HTTPSAddr = "" },
	} {
		c := good
		spoil(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

// A connection that never came up can't have changed anything.
func TestRefusedConnectionIsDefinite(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()
	d, err := New(Config{BaseURL: "https://" + closed, APIKey: "k", CertName: "web", HTTPSAddr: closed, HTTPClient: &http.Client{}})
	if err != nil {
		t.Fatal(err)
	}
	err = d.post(t.Context(), "addcert", url.Values{}, []byte("x"))
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("wanted a definite failure, got %v", err)
	}
}
