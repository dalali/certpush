package devtest

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush"
)

func TestSecretSettings(t *testing.T) {
	got := secretSettings([]string{
		"CERTPUSH_X_URL=https://127.0.0.1:1", "CERTPUSH_X_USERNAME=admin", "CERTPUSH_X_PASSWORD=pw", "CERTPUSH_X_ENABLE_PASSWORD=en=able",
		"CERTPUSH_X_API_KEY=key", "CERTPUSH_X_TOKEN=token", "CERTPUSH_X_TOKEN_SECRET=secret", "CERTPUSH_X_API_TOKEN=",
		"CERTPUSH_X_INSECURE_HOST_KEY=true", "CERTPUSH_X_KEY_FILE=/etc/key",
	})
	if want := []string{"pw", "en=able", "key", "token", "secret"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// Each way a private key can end up in a text is found, and a certificate
// for the same key isn't taken for it.
func TestLeaks(t *testing.T) {
	if got := leaks("login refused for pw-1", []string{"pw-1", "other"}, nil); len(got) != 1 {
		t.Fatalf("secrets: %q", got)
	}
	if got := leaks("login refused", []string{"pw-1"}, nil); len(got) != 0 {
		t.Fatalf("nothing in it, got %q", got)
	}
	for name, rsa := range map[string]bool{"RSA": true, "ECDSA": false} {
		t.Run(name, func(t *testing.T) {
			c := Issue(rsa)
			pair, err := tls.X509KeyPair(c.CertPEM, c.KeyPEM)
			if err != nil {
				t.Fatal(err)
			}
			pkcs8, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			keys := [][]byte{nil, c.KeyPEM}
			lines := strings.Split(strings.TrimSpace(string(c.KeyPEM)), "\n")
			body := strings.Join(lines[1:len(lines)-1], "\n")
			one := base64.StdEncoding.EncodeToString(pkcs8)
			for what, text := range map[string]string{
				"whole":              string(c.KeyPEM),
				"no header":          "answer: " + body,
				"escaped, as JSON":   `{"key":"` + strings.ReplaceAll(body, "\n", `\r\n`) + `"}`,
				"PKCS #8, one line":  one,
				"PKCS #8, cut short": one[:40],
				"wrapped elsewhere":  wrap(one, 76),
				"without its start":  wrap(one[44:], 64),
			} {
				if len(leaks(text, nil, keys)) == 0 {
					t.Errorf("%s: not found", what)
				}
			}
			for what, text := range map[string]string{
				"certificate": string(c.FullChain()),
				"other key":   strings.Split(string(Issue(rsa).KeyPEM), "\n")[3],
				// Each alignment the public key can have in base64.
				"public key": publicKey(t, c),
			} {
				if got := leaks(text, nil, keys); len(got) != 0 {
					t.Errorf("%s taken for the private key: %q", what, got)
				}
			}
		})
	}
}

// recorder keeps what a failing check would print.
type recorder struct{ strings.Builder }

func (r *recorder) Errorf(format string, args ...any) { fmt.Fprintf(r, format+"\n", args...) }

// A finding is reported by its kind.
func TestReportNamesTheKindOnly(t *testing.T) {
	c := Issue(true)
	body := strings.Split(strings.TrimSpace(string(c.KeyPEM)), "\n")
	text := "device answered: made-up-password-1 made-up-token-2\n" + string(c.KeyPEM)
	secrets, keys := []string{"made-up-password-1", "made-up-token-2"}, [][]byte{c.KeyPEM}
	var out recorder
	report(&out, "the error", text, secrets, keys)
	fmt.Fprintln(&out, shown(errors.New(text), secrets, keys...))
	for _, want := range []string{"the error tells a private key\n", "tells a login", "tells the text of a private key", "an error that tells"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q isn't reported", want)
		}
	}
	for i, not := range append([]string{"device answered", "made-up", "PRIVATE KEY-----"}, body[1:len(body)-1]...) {
		if strings.Contains(out.String(), not) {
			t.Errorf("the report quotes the text (piece %d)", i)
		}
	}
	if got := shown(errors.New("HTTP 500"), secrets, keys...); got != "HTTP 500" {
		t.Errorf("an error with nothing in it: %q", got)
	}
}

func wrap(s string, n int) string {
	var b strings.Builder
	for ; len(s) > n; s = s[n:] {
		b.WriteString(s[:n] + "\n")
	}
	return b.String() + s
}

func publicKey(t *testing.T, c certpush.Certificate) string {
	t.Helper()
	b, _ := pem.Decode(c.CertPEM)
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for i := range 3 {
		out.WriteString(base64.StdEncoding.EncodeToString(append(make([]byte, i), leaf.RawSubjectPublicKeyInfo...)) + "\n")
	}
	return out.String()
}
