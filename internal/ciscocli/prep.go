package ciscocli

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/dalali/certpush"
)

// Bundle is a certificate prepared for a Cisco device.
type Bundle struct {
	Leaf  *x509.Certificate
	Chain []*x509.Certificate
	// KeyType is "rsa" or "ec".
	KeyType string
	// PKCS8 is the private key in PKCS #8 DER.
	PKCS8 []byte
}

// Prepare parses the certificate, chain and key and checks that they match.
func Prepare(cert certpush.Certificate) (*Bundle, error) {
	if len(cert.KeyPEM) == 0 {
		return nil, fmt.Errorf("a private key is required")
	}
	var certs []*x509.Certificate
	rest := cert.FullChain()
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificate found in the PEM data")
	}
	kb, _ := pem.Decode(cert.KeyPEM)
	if kb == nil {
		return nil, fmt.Errorf("no PEM private key found")
	}
	var key any
	var err error
	switch kb.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(kb.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(kb.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(kb.Bytes)
	default:
		return nil, fmt.Errorf("unsupported private key PEM type %q (encrypted keys are not supported)", kb.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	b := &Bundle{Leaf: certs[0], Chain: certs[1:]}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		b.KeyType = "rsa"
		if pub, ok := certs[0].PublicKey.(*rsa.PublicKey); !ok || !pub.Equal(&k.PublicKey) {
			return nil, fmt.Errorf("the private key does not match the certificate")
		}
	case *ecdsa.PrivateKey:
		b.KeyType = "ec"
		if pub, ok := certs[0].PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&k.PublicKey) {
			return nil, fmt.Errorf("the private key does not match the certificate")
		}
	case ed25519.PrivateKey:
		return nil, fmt.Errorf("Ed25519 keys are not supported by Cisco devices; use RSA or ECDSA")
	default:
		return nil, fmt.Errorf("unsupported private key type %T", key)
	}
	if b.PKCS8, err = x509.MarshalPKCS8PrivateKey(key); err != nil {
		return nil, err
	}
	return b, nil
}

// PKCS12Base64 returns the bundle as a PKCS #12 file in base64, split into
// 64-character lines for pasting into the terminal.
func (b *Bundle) PKCS12Base64(password string) ([]string, error) {
	der, err := b.PKCS12(password)
	if err != nil {
		return nil, err
	}
	return Base64Lines(der), nil
}

// Base64Lines encodes data in base64 lines of 64 characters, for pasting.
func Base64Lines(data []byte) []string {
	s := base64.StdEncoding.EncodeToString(data)
	var lines []string
	for len(s) > 64 {
		lines = append(lines, s[:64])
		s = s[64:]
	}
	return append(lines, s)
}

// PKCS12 returns the bundle as a PKCS #12 file.
func (b *Bundle) PKCS12(password string) ([]byte, error) {
	return EncodePKCS12(b.PKCS8, append([]*x509.Certificate{b.Leaf}, b.Chain...), password)
}

// NameRE checks a trustpoint name prefix: it goes into CLI commands.
var NameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

// TrustpointName names the trustpoint for a certificate: the prefix, the
// expiry date and the last 8 hex digits of the serial number. The same
// certificate always gets the same name, so a rerun finds the trustpoint it
// created before instead of importing again.
func TrustpointName(prefix string, leaf *x509.Certificate) string {
	serial := strings.ToUpper(leaf.SerialNumber.Text(16))
	if len(serial) > 8 {
		serial = serial[len(serial)-8:]
	}
	return fmt.Sprintf("%s-%s-%s", prefix, leaf.NotAfter.UTC().Format("20060102"), serial)
}

// Passphrase returns a random letters-and-digits passphrase for the PKCS #12
// file. Cisco warns that characters such as " + * ^ ( ) [ ] \ break the
// import, and IOS forbids "?".
func Passphrase() (string, error) {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	out := make([]byte, 24)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
