package sonicwall

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // PKCS#12's key derivation
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// An answer counts only when it is one document, says everything once, and
// has the types it should.
func TestWhichAnswersCount(t *testing.T) {
	deep := `{"a":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `}`
	for body, want := range map[string]bool{
		`{"status":{"success":true}}`:      true,
		`{"a":[1,{"b":null}],"c":{"b":2}}`: true,
		``:                                 false,
		`{"a":1`:                           false,
		`{"a":[1,`:                         false,
		`{"a":1} {"a":1}`:                  false,
		`{"a":1,"a":2}`:                    false,
		`{"a":1,"A":2}`:                    false,
		`{"a":[{"b":1,"b":1}]}`:            false,
		`{"status":{"success":false,"success":true}}`: false,
		deep: false,
	} {
		if got := uniqueJSON([]byte(body)); got != want {
			t.Errorf("%.60s: %t, want %t", body, got, want)
		}
	}
	for body, want := range map[string]bool{
		`{"status":{"success":true,"info":[{"code":"E_OK"},{}]}}`: true,
		`{"status":{"success":false}}`:                            true,
		`{"status":"ok"}`:                                         false,
		`{"status":{"success":"true"}}`:                           false,
		`{"status":{"success":true,"info":"E_OK"}}`:               false,
		`{"status":{"success":true,"info":["E_OK"]}}`:             false,
		`{"status":{"success":true,"info":[{"code":1}]}}`:         false,
	} {
		var raw map[string]any
		if err := json.Unmarshal([]byte(body), &raw); err != nil {
			t.Fatal(err)
		}
		if _, got := exactStatus(raw); got != want {
			t.Errorf("%s: %t, want %t", body, got, want)
		}
	}
}

func TestRestartWords(t *testing.T) {
	for _, c := range []struct {
		answer any
		state  string
		known  bool
	}{
		{nil, "", true}, {false, "", true}, {true, "TRUE", true}, {"", "", true}, {" none ", "", true}, {"False", "", true},
		{"appliance", "APPLIANCE", true}, {"CHASSIS", "CHASSIS", true}, {"true", "TRUE", true}, {"soon", "", false}, {1.0, "", false},
	} {
		if state, known := restartStatus(c.answer); state != c.state || known != c.known {
			t.Errorf("%v: %q, %t", c.answer, state, known)
		}
	}
}

// What is left of an error says what kind it was, and nothing else.
func TestCausesKeepTheirKind(t *testing.T) {
	const private = "private-host.example.test"
	is := func(want error) func(error) bool { return func(err error) bool { return errors.Is(err, want) } }
	for name, c := range map[string]struct {
		err  error
		kept func(error) bool
	}{
		"timeout": {&net.DNSError{Err: private, IsTimeout: true}, func(err error) bool {
			var n net.Error
			return errors.As(err, &n) && n.Timeout()
		}},
		"network": {&net.DNSError{Err: private}, func(err error) bool {
			var n net.Error
			return errors.As(err, &n) && !n.Timeout()
		}},
		"untrusted": {&tls.CertificateVerificationError{Err: errors.New(private)}, func(err error) bool {
			var e *tls.CertificateVerificationError
			return errors.As(err, &e) && len(e.UnverifiedCertificates) == 0 && preDispatch(err)
		}},
		"dial":      {&net.OpError{Op: "dial", Err: errors.New(private)}, dialFailed},
		"not sent":  {notDispatched{errors.New(private)}, preDispatch},
		"cancelled": {context.Canceled, is(context.Canceled)},
		"status": {&httpx.StatusError{Code: 503, Body: private}, func(err error) bool {
			var s *httpx.StatusError
			return errors.As(err, &s) && s.Code == 503 && s.Body == ""
		}},
		"redirect": {safeRedirect{}, func(err error) bool {
			var r devmsg.RedirectRefuser
			return errors.As(err, &r) && r.RedirectRefused()
		}},
		"anything else": {errors.New(private), func(err error) bool { return err != nil }},
	} {
		t.Run(name, func(t *testing.T) {
			err := safeCause(c.err)
			if !c.kept(err) || strings.Contains(err.Error(), private) || strings.Contains(devmsg.Safe(err), private) {
				t.Errorf("became %v", err)
			}
		})
	}
	if safeCause(nil) != nil {
		t.Error("no error became one")
	}
}

// Trying the other import form helps only when the form was refused.
func TestWhichRefusalsAreAboutTheForm(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"refused":         {&answered{}, true},
		"refused, 400":    {&answered{cause: &httpx.StatusError{Code: 400}}, true},
		"the login":       {&answered{cause: &httpx.StatusError{Code: 401}}, false},
		"the right":       {&answered{codes: []string{"E_FORBIDDEN"}}, false},
		"too many":        {&answered{cause: &httpx.StatusError{Code: 429}}, false},
		"no clear answer": {errResultUnconfirmed, false},
	} {
		if got := refused(c.err); got != c.want {
			t.Errorf("%s: %t, want %t", name, got, c.want)
		}
	}
}

// deriveKey is RFC 7292's appendix B.2 once more, with the addition of step
// 6C done byte by byte, to compare p12KDF with.
func deriveKey(id byte, password, salt []byte, iterations, size int) []byte {
	repeat := func(b []byte) []byte {
		var out []byte
		for len(b) > 0 && (len(out) == 0 || len(out)%64 != 0 || len(out) < len(b)) {
			out = append(out, b[len(out)%len(b)])
		}
		return out
	}
	in := append(repeat(salt), repeat(password)...)
	var out []byte
	for len(out) < size {
		a := append(bytes.Repeat([]byte{id}, 64), in...)
		for range iterations {
			sum := sha1.Sum(a) //nolint:gosec
			a = sum[:]
		}
		out = append(out, a...)
		for block := 0; block < len(in); block += 64 {
			carry := 1
			for i := 63; i >= 0; i-- {
				carry += int(in[block+i]) + int(a[i%len(a)])
				in[block+i] = byte(carry)
				carry >>= 8
			}
		}
	}
	return out[:size]
}

// A part of the derivation shows in one of some hundred salts only.
func TestKeyDerivation(t *testing.T) {
	password := bmpPassword("fixture")
	for n := range 2000 {
		salt := []byte{byte(n), byte(n >> 8), 3, 4, 5, 6, 7, 8}
		if got, want := p12KDF(1, password, salt, 2, 60), deriveKey(1, password, salt, 2, 60); !bytes.Equal(got, want) {
			t.Fatalf("salt %s: %x, want %x", hex.EncodeToString(salt), got, want)
		}
	}
	if got := p12KDF(3, nil, []byte("12345678"), 1, 20); !bytes.Equal(got, deriveKey(3, nil, []byte("12345678"), 1, 20)) {
		t.Error("without a password")
	}
}

func TestPKCS12NeedsAMatchingPair(t *testing.T) {
	cert, key := testcert.SelfSigned("fw.example.test")
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	block := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }
	for name, c := range map[string]struct{ key, chain []byte }{
		"no key":                       {nil, cert},
		"a broken key":                 {block("PRIVATE KEY", []byte("x")), cert},
		"a key that no TLS server has": {block("PRIVATE KEY", der), cert},
		"no certificate":               {key, key},
		"a broken certificate":         {key, block("CERTIFICATE", []byte("x"))},
	} {
		if _, err := encodePKCS12(c.key, c.chain, "fixture"); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

// Before anything is staged every answer stops the run with a definite error.
func TestStopsBeforeTheImport(t *testing.T) {
	const ok = `{"status":{"success":true}}`
	for name, c := range map[string]struct{ auth, mode, pending, want string }{
		"another administrator has the mode": {`{"status":{"success":true},"config_mode":"No","curr_config_type":"GUI"}`, ok, `{}`, "another administrator"},
		"the mode is refused":                {`{"status":{"success":true},"config_mode":"No"}`, `{"status":{"success":false}}`, `{}`, "could not switch to configuration mode"},
		"a pending flag":                     {ok, ok, `{"pending_config":true}`, "pending"},
		"only the flag beside the status":    {ok, ok, `{"status":{"success":true,"pending_config":true}}`, "flag is set or unreadable"},
	} {
		t.Run(name, func(t *testing.T) {
			var imports int
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := ok
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/sonicos/auth":
					body = c.auth
				case r.URL.Path == "/api/sonicos/config-mode":
					body = c.mode
				case r.Method == http.MethodGet && r.URL.Path == "/api/sonicos/config/pending":
					body = c.pending
				case r.Method == http.MethodPut:
					imports++
				}
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "fixture", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if d.Name() != "sonicwall" {
				t.Errorf("named %q", d.Name())
			}
			cert, key := testcert.SelfSigned("fw.example.test")
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: cert, KeyPEM: key})
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.want) || imports != 0 {
				t.Errorf("after %d changes: %v", imports, err)
			}
		})
	}
}

// A run that is cancelled while the new name isn't known yet stops asking.
// It is cancelled when the whole first refusal was read, so the run is between
// that one and the next request.
func TestCancelledWhileTheNameIsUnknown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sent := 0
	client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		sent++
		body := strings.NewReader(`{"status":{"success":false,"info":[{"code":"E_NO_MATCH"}]}}`)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Request: r, Body: onClose{body, func() {
			if body.Len() > 0 {
				t.Error("the answer wasn't read to its end")
			}
			cancel()
		}}}, nil
	})}
	d, err := New(Config{BaseURL: "https://fw.example.test", Username: "admin", Password: "fixture", HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	s := &session{d: d, client: client}
	if err := s.choose(ctx, map[string]string{}); !errors.Is(err, context.Canceled) || !positiveRefusal(err) {
		t.Errorf("got %v", err)
	}
	if sent != 1 {
		t.Errorf("%d requests, want 1", sent)
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type onClose struct {
	io.Reader
	f func()
}

func (c onClose) Close() error { c.f(); return nil }

func TestSettings(t *testing.T) {
	for name, c := range map[string]Config{
		"no address":    {Username: "admin", Password: "fixture"},
		"no user":       {BaseURL: "https://192.0.2.1", Password: "fixture"},
		"no password":   {BaseURL: "https://192.0.2.1", Username: "admin"},
		"no known form": {BaseURL: "https://192.0.2.1", Username: "admin", Password: "fixture", ImportForm: "6.5"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}
