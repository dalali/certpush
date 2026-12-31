package testcert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

// Shape describes a certificate that is out of the ordinary. Its zero value,
// with Names set, is an ordinary one: an RSA 2048 key and a leaf of one day
// from one ECDSA intermediate.
type Shape struct {
	// Key is rsa2048, rsa3072, rsa4096, p256, p384, p521 or ed25519.
	Key string
	// OldKeyPEM writes the key as PKCS #1 (RSA) or SEC 1 (ECDSA) instead of
	// PKCS #8.
	OldKeyPEM bool
	// RSACA has the CA sign with RSA instead of ECDSA.
	RSACA bool
	// Intermediates is how many come with the leaf. 0 means 1; -1 means that
	// a root signs the leaf and the chain is empty.
	Intermediates int
	// WithRoot puts the root at the end of the chain.
	WithRoot bool
	// Names are the DNS names, and IPs further addresses.
	Names []string
	IPs   []net.IP
	// CN is the common name, when it isn't the first of Names.
	CN string
	// NoCN leaves the subject empty, as some ACME profiles do.
	NoCN bool
	// NoKeyID leaves the subject key identifier out, as some ACME profiles do.
	NoKeyID bool
	// OnlyCN names the first of Names in the subject alone.
	OnlyCN bool
	// SignOnly leaves key encipherment out of an RSA key's usage.
	SignOnly bool
	// From and To are relative to now. Zero means an hour ago and in a day.
	From, To time.Duration
}

// Make makes a certificate of the shape, its chain and its key.
func Make(s Shape) (leafPEM, chainPEM, keyPEM []byte) {
	if s.Intermediates == 0 {
		s.Intermediates = 1
	}
	if s.From == 0 {
		s.From = -time.Hour
	}
	if s.To == 0 {
		s.To = 24 * time.Hour
	}
	now := time.Now()
	// Software that finds an issuer by its name would mix up two CAs that
	// have the same one, which real CAs don't.
	ca := serial().Text(36)
	issuer, issuerKey := authority("certpush test root "+ca, s.RSACA, nil, nil)
	root := issuer
	roots.Lock()
	roots.pem = append(roots.pem, encode(root.Raw)...)
	roots.Unlock()
	var chain []byte // nearest to the leaf first
	for i := range max(s.Intermediates, 0) {
		issuer, issuerKey = authority(fmt.Sprintf("certpush test intermediate %d %s", i+1, ca), s.RSACA, issuer, issuerKey)
		chain = append(encode(issuer.Raw), chain...)
	}
	if s.WithRoot {
		chain = append(chain, encode(root.Raw)...)
	}
	key := makeKey(s.Key)
	leaf := &x509.Certificate{
		SerialNumber: serial(), DNSNames: s.Names, IPAddresses: s.IPs,
		NotBefore: now.Add(s.From), NotAfter: now.Add(s.To),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, ok := key.(*rsa.PrivateKey); ok && !s.SignOnly {
		leaf.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	// A common name holds at most 64 characters.
	if !s.NoCN && len(s.Names) > 0 && len(s.Names[0]) <= 64 {
		leaf.Subject = pkix.Name{CommonName: s.Names[0]}
	}
	if s.CN != "" {
		leaf.Subject = pkix.Name{CommonName: s.CN}
	}
	if s.OnlyCN {
		leaf.DNSNames = nil
	}
	if !s.NoKeyID {
		leaf.SubjectKeyId = keyID(key.Public())
	}
	der := must(x509.CreateCertificate(rand.Reader, leaf, issuer, key.Public(), issuerKey))
	return encode(der), chain, encodeKey(key, s.OldKeyPEM)
}

// Roots returns the root certificate of every CA that Make has made so far.
func Roots() []byte {
	roots.Lock()
	defer roots.Unlock()
	return bytes.Clone(roots.pem)
}

var roots struct {
	sync.Mutex
	pem []byte
}

func encode(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func serial() *big.Int { return must(rand.Int(rand.Reader, big.NewInt(1<<62))) }

// RSA CA keys take a while to make, so they are made once.
var rsaCAKeys = [2]func() *rsa.PrivateKey{
	sync.OnceValue(func() *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, 2048)) }),
	sync.OnceValue(func() *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, 2048)) }),
}

// authority makes a CA certificate, signed by issuer or, when that is nil,
// by itself.
func authority(name string, rsaKey bool, issuer *x509.Certificate, issuerKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	var key crypto.Signer
	switch {
	case !rsaKey:
		key = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	case issuer == nil:
		key = rsaCAKeys[0]()
	default:
		key = rsaCAKeys[1]()
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if issuer == nil {
		issuer, issuerKey = tmpl, key
	}
	return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), issuerKey)))), key
}

func makeKey(kind string) crypto.Signer {
	switch kind {
	case "", "rsa2048":
		return must(rsa.GenerateKey(rand.Reader, 2048))
	case "rsa3072":
		return must(rsa.GenerateKey(rand.Reader, 3072))
	case "rsa4096":
		return must(rsa.GenerateKey(rand.Reader, 4096))
	case "p256":
		return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	case "p384":
		return must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	case "p521":
		return must(ecdsa.GenerateKey(elliptic.P521(), rand.Reader))
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return must(k, err)
	}
	panic("testcert: no key type " + kind)
}

func encodeKey(key crypto.Signer, old bool) []byte {
	if old {
		switch k := key.(type) {
		case *rsa.PrivateKey:
			return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
		case *ecdsa.PrivateKey:
			return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: must(x509.MarshalECPrivateKey(k))})
		}
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))})
}
