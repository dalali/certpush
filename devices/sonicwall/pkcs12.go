package sonicwall

import (
	"crypto"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // PKCS#12 MAC and key derivation as in "openssl pkcs12 -export -legacy"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"unicode/utf16"
)

// This file writes a PKCS#12 (RFC 7292) file the way "openssl pkcs12 -export
// -legacy" does: certificates in an EncryptedData with
// pbeWithSHAAnd3-KeyTripleDES-CBC, the key in a PKCS8ShroudedKeyBag with the
// same algorithm, and an HMAC-SHA1 MAC. That is the most widely accepted
// variant; the module has no PKCS#12 encoder and no new dependency is added.

var (
	oidData               = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidPBEWithSHA3KeyTDES = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidShroudedKeyBag     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509Certificate    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidLocalKeyID         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
	oidSHA1               = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
)

const p12Iterations = 2048

type p12Algorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type p12PBEParams struct {
	Salt       []byte
	Iterations int
}

type p12Attribute struct {
	ID     asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type p12SafeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue
	Attributes []p12Attribute `asn1:"set,optional"`
}

type p12CertBag struct {
	ID   asn1.ObjectIdentifier
	Data asn1.RawValue
}

type p12EncryptedKey struct {
	Algorithm p12Algorithm
	Data      []byte
}

type p12ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue
}

type p12EncryptedContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Algorithm   p12Algorithm
	Content     asn1.RawValue
}

type p12EncryptedData struct {
	Version int
	Info    p12EncryptedContentInfo
}

type p12DigestInfo struct {
	Algorithm p12Algorithm
	Digest    []byte
}

type p12MacData struct {
	Mac        p12DigestInfo
	Salt       []byte
	Iterations int
}

type p12PFX struct {
	Version  int
	AuthSafe p12ContentInfo
	MacData  p12MacData
}

func explicit0(der []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der}
}

// bmpPassword encodes a password as a NUL-terminated big-endian UTF-16 string.
func bmpPassword(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2*len(u)+2)
	for _, c := range u {
		out = append(out, byte(c>>8), byte(c))
	}
	return append(out, 0, 0)
}

// p12KDF is the PKCS#12 key derivation (RFC 7292 appendix B.2) with SHA-1.
func p12KDF(id byte, password, salt []byte, iterations, size int) []byte {
	const v = 64 // SHA-1 block size
	fill := func(b []byte) []byte {
		if len(b) == 0 {
			return nil
		}
		n := v * ((len(b) + v - 1) / v)
		out := make([]byte, n)
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	D := make([]byte, v)
	for i := range D {
		D[i] = id
	}
	I := append(fill(salt), fill(password)...)
	var out []byte
	one := big.NewInt(1)
	for len(out) < size {
		h := sha1.New() //nolint:gosec
		h.Write(D)
		h.Write(I)
		A := h.Sum(nil)
		for i := 1; i < iterations; i++ {
			s := sha1.Sum(A) //nolint:gosec
			A = s[:]
		}
		out = append(out, A...)
		if len(out) >= size {
			break
		}
		B := fill(A)[:v]
		Bn := new(big.Int).SetBytes(B)
		for j := 0; j < len(I); j += v {
			Ij := new(big.Int).SetBytes(I[j : j+v])
			Ij.Add(Ij, Bn)
			Ij.Add(Ij, one)
			b := Ij.Bytes()
			switch {
			case len(b) > v:
				b = b[len(b)-v:]
			case len(b) < v:
				b = append(make([]byte, v-len(b)), b...)
			}
			copy(I[j:j+v], b)
		}
	}
	return out[:size]
}

func tdesEncrypt(password []byte, plain []byte) (p12Algorithm, []byte, error) {
	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return p12Algorithm{}, nil, err
	}
	params, err := asn1.Marshal(p12PBEParams{Salt: salt, Iterations: p12Iterations})
	if err != nil {
		return p12Algorithm{}, nil, err
	}
	key := p12KDF(1, password, salt, p12Iterations, 24)
	iv := p12KDF(2, password, salt, p12Iterations, 8)
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return p12Algorithm{}, nil, err
	}
	pad := 8 - len(plain)%8
	data := append(append([]byte{}, plain...), make([]byte, pad)...)
	for i := len(plain); i < len(data); i++ {
		data[i] = byte(pad)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	return p12Algorithm{Algorithm: oidPBEWithSHA3KeyTDES, Parameters: asn1.RawValue{FullBytes: params}}, data, nil
}

// parseKey reads a PEM private key in PKCS#1, SEC 1 or PKCS#8 form.
func parseKey(keyPEM []byte) (any, error) {
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return nil, errors.New("private key is not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unsupported private key %q", b.Type)
}

func publicKeyOf(k any) any {
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	}
	return nil
}

func samePublicKey(a, b any) bool {
	ea, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && b != nil && ea.Equal(b)
}

// encodePKCS12 builds a PKCS#12 file holding the key, the leaf certificate
// (first in chainPEM) and the rest of the chain.
func encodePKCS12(keyPEM, chainPEM []byte, password string) ([]byte, error) {
	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, err
	}
	var certs [][]byte
	rest := chainPEM
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			certs = append(certs, b.Bytes)
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate")
	}
	leaf, err := x509.ParseCertificate(certs[0])
	if err != nil {
		return nil, err
	}
	if !samePublicKey(leaf.PublicKey, publicKeyOf(key)) {
		return nil, errors.New("the private key does not match the certificate")
	}
	pw := bmpPassword(password)
	keyID := sha1.Sum(certs[0]) //nolint:gosec
	idValue, err := asn1.Marshal(keyID[:])
	if err != nil {
		return nil, err
	}
	localKeyID := []p12Attribute{{ID: oidLocalKeyID, Values: []asn1.RawValue{{FullBytes: idValue}}}}

	// Certificates, encrypted.
	var certBags []p12SafeBag
	for i, der := range certs {
		octets, err := asn1.Marshal(der)
		if err != nil {
			return nil, err
		}
		cb, err := asn1.Marshal(p12CertBag{ID: oidX509Certificate, Data: explicit0(octets)})
		if err != nil {
			return nil, err
		}
		bag := p12SafeBag{ID: oidCertBag, Value: explicit0(cb)}
		if i == 0 {
			bag.Attributes = localKeyID
		}
		certBags = append(certBags, bag)
	}
	certContents, err := asn1.Marshal(certBags)
	if err != nil {
		return nil, err
	}
	alg, enc, err := tdesEncrypt(pw, certContents)
	if err != nil {
		return nil, err
	}
	ed, err := asn1.Marshal(p12EncryptedData{Version: 0, Info: p12EncryptedContentInfo{
		ContentType: oidData, Algorithm: alg,
		Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: enc},
	}})
	if err != nil {
		return nil, err
	}

	// Key, shrouded.
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	kalg, kenc, err := tdesEncrypt(pw, pkcs8)
	if err != nil {
		return nil, err
	}
	ek, err := asn1.Marshal(p12EncryptedKey{Algorithm: kalg, Data: kenc})
	if err != nil {
		return nil, err
	}
	keyContents, err := asn1.Marshal([]p12SafeBag{{ID: oidShroudedKeyBag, Value: explicit0(ek), Attributes: localKeyID}})
	if err != nil {
		return nil, err
	}
	keyOctets, err := asn1.Marshal(keyContents)
	if err != nil {
		return nil, err
	}

	authSafe, err := asn1.Marshal([]p12ContentInfo{
		{ContentType: oidEncryptedData, Content: explicit0(ed)},
		{ContentType: oidData, Content: explicit0(keyOctets)},
	})
	if err != nil {
		return nil, err
	}
	macSalt := make([]byte, 8)
	if _, err := rand.Read(macSalt); err != nil {
		return nil, err
	}
	mac := hmac.New(sha1.New, p12KDF(3, pw, macSalt, p12Iterations, 20))
	mac.Write(authSafe)
	authOctets, err := asn1.Marshal(authSafe)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(p12PFX{
		Version:  3,
		AuthSafe: p12ContentInfo{ContentType: oidData, Content: explicit0(authOctets)},
		MacData: p12MacData{
			Mac:        p12DigestInfo{Algorithm: p12Algorithm{Algorithm: oidSHA1, Parameters: asn1.NullRawValue}, Digest: mac.Sum(nil)},
			Salt:       macSalt,
			Iterations: p12Iterations,
		},
	})
}
