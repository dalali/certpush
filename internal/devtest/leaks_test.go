package devtest

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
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
	if got := leaks("login refused for pw-1", []string{"pw-1", "other"}, nil); !slices.Equal(got, []string{`"pw-1"`}) {
		t.Fatalf("secrets: %q", got)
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
