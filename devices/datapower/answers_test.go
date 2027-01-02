package datapower

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestWhichObjectsCount(t *testing.T) {
	for body, want := range map[string]bool{
		`{}`:                                   true,
		` {"a":[1,{"b":null}],"c":{"b":"x"}} `: true,
		``:                                     false,
		`[]`:                                   false,
		`{"a":1`:                               false,
		`{"a":[1,`:                             false,
		`{"a":1}x`:                             false,
		`{"a":1,"A":2}`:                        false,
		`{"a":[{"b":1,"b":1}]}`:                false,
		"{\"a\":\"\xff\"}":                     false,
		`{"a":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `}`: false,
	} {
		if got := validObject([]byte(body)); got != want {
			t.Errorf("%.40q: %t, want %t", body, got, want)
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
		"cut":              {io.ErrUnexpectedEOF, func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		"anything else": {errors.New(private), func(err error) bool {
			var op *net.OpError
			return errors.As(err, &op)
		}},
	} {
		err := transportCause(c.err)
		if !c.kept(err) || strings.Contains(err.Error(), private) {
			t.Errorf("%s became %v", name, err)
		}
	}
	if transportCause(nil) != nil {
		t.Error("no error became one")
	}
	if got := (statusError{op: "read", code: 418}).SafeError(); got != "datapower: read returned HTTP 418" {
		t.Errorf("a status reads as %q", got)
	}
}

// Nothing is staged when a check before it fails.
func TestStopsBeforeStaging(t *testing.T) {
	leaf, key := testcert.SelfSigned("gui.example.test")
	good := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	gui := fmt.Sprintf(`{"WebGUI":{"SSLServerConfigType":"server","SSLServer":%q}}`, profile)
	const rest = `{"RestMgmtInterface":{"SSLConfigType":"server","SSLServer":"rest-only"}}`
	big := make([]byte, 1<<20+1)
	for name, c := range map[string]struct {
		gui, rest, old string
		cert           certpush.Certificate
		want           string
	}{
		"another profile":             {`{"WebGUI":{"SSLServerConfigType":"server","SSLServer":"other"}}`, rest, `{}`, good, "dedicated TLS server profile"},
		"another kind of profile":     {`{"WebGUI":{"SSLServerConfigType":"sni","SSLServer":"` + profile + `"}}`, rest, `{}`, good, "dedicated TLS server profile"},
		"no credentials to replace":   {gui, rest, `{}`, good, "lacks existing identification credentials"},
		"the web binding unreadable":  {"", rest, `{}`, good, "web management binding"},
		"the REST binding unreadable": {gui, "", `{}`, good, "REST management binding"},
		"the profile unreadable":      {gui, rest, "", good, "read profile credentials"},
		"a chain that is too large":   {gui, rest, `{}`, certpush.Certificate{CertPEM: leaf, ChainPEM: big, KeyPEM: key}, "too large"},
		"a key that is too large":     {gui, rest, `{}`, certpush.Certificate{CertPEM: leaf, KeyPEM: big}, "too large"},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := New(Config{BaseURL: "https://192.0.2.1:5554", Username: "fixture", Password: pass, Profile: profile, VerifyAddr: "gui.example.test:9090", AllowSaveDefault: true})
			if err != nil {
				t.Fatal(err)
			}
			d.client.Transport = outcomeTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet {
					t.Errorf("sent %s %s", r.Method, r.URL.Path)
				}
				body := c.old
				switch r.URL.Path {
				case guiPath:
					body = c.gui
				case restPath:
					body = c.rest
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			err = d.Install(t.Context(), c.cert)
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v", err)
			}
		})
	}
}

// The device took the object, but shows it with another value.
func TestStagedObjectReadsBackDifferent(t *testing.T) {
	var sent []string
	d := &Device{origin: "https://fixture.example.test", client: &http.Client{Transport: outcomeTransport(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.Method)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"CryptoKey":{"name":"cp-1","Filename":"cert:///other.pem"}}`))}, nil
	})}}
	var staged []string
	err := d.create(t.Context(), "CryptoKey", "cp-1", payload{"name": "cp-1", "Filename": "cert:///cp-1.pem"}, &staged)
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || len(staged) != 1 {
		t.Errorf("%d staged: %v", len(staged), err)
	}
	if len(sent) != 2 || sent[0] == http.MethodGet || sent[1] != http.MethodGet {
		t.Errorf("sent %v, want the object once and one look at it", sent)
	}
}

func TestAPICAFile(t *testing.T) {
	file := t.TempDir() + "/ca.pem"
	c := Config{BaseURL: "https://192.0.2.1:5554", Username: "fixture", Password: pass, Profile: profile, VerifyAddr: "gui.example.test:9090", AllowSaveDefault: true, CAFile: file}
	for _, step := range []struct {
		content []byte
		want    string
	}{{nil, "cannot read"}, {[]byte("x"), "cannot load"}, {testcert.CSRCA(), ""}} {
		if step.content != nil {
			if err := os.WriteFile(file, step.content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := New(c); (err == nil) != (step.want == "") || err != nil && !strings.Contains(err.Error(), step.want) {
			t.Errorf("wanted %q, got %v", step.want, err)
		}
	}
}
