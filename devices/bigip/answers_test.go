package bigip

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// The profile already uses the objects that a run replaces. When another of
// its entries could have the same kind of key, nothing may be sent.
func TestOtherEntriesOfTheProfile(t *testing.T) {
	const own = `{"name":"default","cert":"/Common/web.crt","key":"/Common/web.key"}`
	cert, key := testcert.SelfSigned("vip.example.com") // elliptic curve
	for name, c := range map[string]struct {
		profile, keyType string
		want             string // in the error, or "" when the run goes on
	}{
		"only its own":             {own, "", ""},
		"another kind of key":      {own + `,{"name":"b","cert":"/Common/b.crt","key":"/Common/b.key"}`, `{"keyType":"rsa-private"}`, ""},
		"an empty entry":           {own + `,{"name":"b"}`, "", ""},
		"the same kind of key":     {own + `,{"name":"b","cert":"/Common/b.crt","key":"/Common/b.key"}`, `{"keyType":"ec-private"}`, "already has another entry"},
		"a certificate, no key":    {own + `,{"name":"b","cert":"/Common/b.crt"}`, "", "cannot confirm the key type"},
		"a key of an unknown kind": {own + `,{"name":"b","cert":"/Common/b.crt","key":"/Common/b.key"}`, `{}`, "cannot confirm the key type"},
		"a profile that's no JSON": {`"`, "", "read profile"},
	} {
		t.Run(name, func(t *testing.T) {
			stopped := errors.New("fixture: far enough")
			d, err := New(Config{BaseURL: "https://192.0.2.1", Username: "u", Password: "p", ObjectName: "web", Profile: "clientssl", HTTPClient: &http.Client{Transport: scenarioTransport(func(r *http.Request) (*http.Response, error) {
				var body string
				switch {
				case r.Method != http.MethodGet:
					return nil, stopped
				case strings.Contains(r.URL.Path, "/ssl-key/"):
					body = c.keyType
				default:
					body = `{"certKeyChain":[` + c.profile + `]}`
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: cert, KeyPEM: key})
			if c.want == "" {
				if !errors.Is(err, stopped) {
					t.Errorf("didn't go on: %v", err)
				}
				return
			}
			if err == nil || errors.Is(err, stopped) || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v", err)
			}
		})
	}
}

func TestWhereItChecks(t *testing.T) {
	for verify, want := range map[string]string{"": "192.0.2.1:443", "vip.example.com": "vip.example.com:443", "vip.example.com:8443": "vip.example.com:8443"} {
		d, err := New(Config{BaseURL: "https://192.0.2.1", Username: "u", Password: "p", VerifyAddr: verify})
		if err != nil {
			t.Fatal(err)
		}
		if d.Address() != want || d.Name() != "bigip" {
			t.Errorf("%q: %s at %s, want %s", verify, d.Name(), d.Address(), want)
		}
	}
	if _, err := New(Config{Username: "u", Password: "p"}); err == nil {
		t.Error("no address is accepted")
	}
}

func TestNamesOfOneRun(t *testing.T) {
	for name, want := range map[string]string{"web.key": "web-1f.key", "web": "web-1f", "web.example.com.crt": "web.example.com-1f.crt"} {
		if got := uploadName(name, "1f"); got != want {
			t.Errorf("%s became %s, want %s", name, got, want)
		}
	}
	a, err := runSuffix()
	if err != nil {
		t.Fatal(err)
	}
	if b, err := runSuffix(); err != nil || a == b {
		t.Errorf("two runs have the suffix %s (%v)", a, err)
	}
	err = unconfirmed(t.Context(), "7", "fixture", nil, nil)
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "already removed") {
		t.Errorf("without files: %v", err)
	}
}

// What a reply with status 200 has to look like to count as done. Nothing in
// it is asked for, but what contradicts the status isn't taken.
func TestPostCommitReceipt(t *testing.T) {
	for reply, want := range map[string]bool{
		``:             true,
		`{}`:           true,
		`{"name":"x"}`: true,
		`{"code":200}`: true,
		`{"code":200,"errorStack":[],"apiError":0}`:               true,
		`{"state":"COMPLETED"}`:                                   true,
		`{"certKeyChain":[{"name":"a","key":null},{"name":"b"}]}`: true,

		`[]`:                              false,
		`{"code":400}`:                    false,
		`{"code":null}`:                   false,
		`{"code":200,"Code":200}`:         false,
		`{"apiError":0}`:                  false,
		`{"code":200,"apiError":1}`:       false,
		`{"code":200,"apiError":null}`:    false,
		`{"code":200,"apiError":"none"}`:  false,
		`{"code":200,"errorStack":["x"]}`: false,
		`{"state":"FAILED"}`:              false,
		`{"name":`:                        false,
		`{"name":"x"`:                     false,
		`{"name":"x"}}`:                   false,
		`{"name":"x",1:2}`:                false,
		`{"certKeyChain":[{"name":"a","Name":"b"}]}`:        false,
		`{"certKeyChain":[{"name":"a","x":{"k":1,"k":2}}]}`: false,
	} {
		if got := postCommitReceipt([]byte(reply)); got != want {
			t.Errorf("%s: %v", reply, got)
		}
	}
}

// The reason of a failure after the commit says what kind it was, and holds
// neither the peer's names nor its certificate.
func TestPostCommitCauseKeepsTheKindOnly(t *testing.T) {
	const private = "fw01.private.example"
	leaf := &x509.Certificate{DNSNames: []string{private}, Subject: pkix.Name{CommonName: private}}
	unknown := x509.UnknownAuthorityError{Cert: leaf}
	expired := x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired, Detail: private}
	host := x509.HostnameError{Certificate: leaf, Host: private}
	isUnknown := func(err error) bool { var e x509.UnknownAuthorityError; return errors.As(err, &e) && e.Cert == nil }
	isExpired := func(err error) bool {
		var e x509.CertificateInvalidError
		return errors.As(err, &e) && e.Reason == x509.Expired && e.Cert == nil
	}
	isHost := func(err error) bool {
		var e x509.HostnameError
		return errors.As(err, &e) && e.Host == "" && len(e.Certificate.DNSNames) == 0
	}
	isTLS := func(err error) bool {
		var e *tls.CertificateVerificationError
		return errors.As(err, &e) && len(e.UnverifiedCertificates) == 0
	}
	trust := func(err error) error {
		return &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{leaf}, Err: err}
	}
	for name, c := range map[string]struct {
		err  error
		want []func(error) bool
	}{
		"unknown CA":               {unknown, []func(error) bool{isUnknown}},
		"expired":                  {expired, []func(error) bool{isExpired}},
		"another name":             {host, []func(error) bool{isHost}},
		"unknown CA, from TLS":     {trust(unknown), []func(error) bool{isTLS, isUnknown}},
		"expired, from TLS":        {trust(expired), []func(error) bool{isTLS, isExpired}},
		"another name, from TLS":   {trust(host), []func(error) bool{isTLS, isHost}},
		"something else, from TLS": {trust(errors.New(private)), []func(error) bool{isTLS}},
		"a timeout of the network": {&net.DNSError{Name: private, IsTimeout: true}, []func(error) bool{func(err error) bool { return errors.Is(err, context.DeadlineExceeded) }}},
		"something else":           {errors.New(private), nil},
	} {
		got := safePostCommitCause(&url.Error{Op: "Get", URL: "https://" + private, Err: c.err})
		for _, is := range c.want {
			if !is(got) {
				t.Errorf("%s: the kind is lost: %#v", name, got)
			}
		}
		if got == nil || strings.Contains(got.Error(), private) {
			t.Errorf("%s: got %v", name, got)
		}
	}
	if err := safePostCommitCause(nil); err != nil {
		t.Errorf("no reason: %v", err)
	}
}
