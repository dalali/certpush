package ciscocli

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // PKCS#12 with SHA-1 is what older Cisco releases accept
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"unicode/utf16"
)

// PKCS #12 (RFC 7292) object identifiers.
var (
	oidData                = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidPBEWithSHA3KeyTDES  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidKeyBag8Shrouded     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidCertTypeX509        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidLocalKeyID          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
	oidSHA1                = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	pkcs12Iterations       = 2048
	pkcs12SaltLen          = 8
	errPKCS12NoCertificate = errors.New("pkcs12: no certificate")
)

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type pbeParams struct {
	Salt       []byte
	Iterations int
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type encryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm algorithmIdentifier
	EncryptedContent           []byte `asn1:"tag:0,optional"`
}

type encryptedData struct {
	Version              int
	EncryptedContentInfo encryptedContentInfo
}

type encryptedPrivateKeyInfo struct {
	AlgorithmIdentifier algorithmIdentifier
	EncryptedData       []byte
}

type attribute struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

type safeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue `asn1:"tag:0,explicit"`
	Attributes []attribute   `asn1:"set,optional"`
}

type certBag struct {
	ID   asn1.ObjectIdentifier
	Data []byte `asn1:"tag:0,explicit"`
}

type digestInfo struct {
	Algorithm algorithmIdentifier
	Digest    []byte
}

type macData struct {
	Mac        digestInfo
	MacSalt    []byte
	Iterations int `asn1:"optional,default:1"`
}

type pfxPdu struct {
	Version  int
	AuthSafe contentInfo
	MacData  macData `asn1:"optional"`
}

// EncodePKCS12 builds a PKCS #12 file holding the private key (PKCS #8 DER),
// the leaf certificate and its chain, protected with password.
//
// It uses the "legacy" algorithms on purpose: pbeWithSHAAnd3-KeyTripleDES-CBC
// for both the key and the certificates, and an HMAC-SHA1 MAC. Cisco
// documents that IOS XE before 17.12.1 rejects PKCS #12 files with a SHA-256
// MAC (CSCvz41428) and that files from OpenSSL 3 need "-legacy -descert
// -macalg sha1"; ASA users report the same. This matches those flags.
func EncodePKCS12(pkcs8Key []byte, certs []*x509.Certificate, password string) ([]byte, error) {
	if len(certs) == 0 {
		return nil, errPKCS12NoCertificate
	}
	pw := bmpString(password)
	keyID := sha1.Sum(certs[0].Raw) //nolint:gosec // localKeyId, not a security property
	localKeyID, err := localKeyIDAttr(keyID[:])
	if err != nil {
		return nil, err
	}

	// Certificates: one SafeContents, encrypted, inside an EncryptedData.
	var certBags []safeBag
	for i, c := range certs {
		cb, err := asn1.Marshal(certBag{ID: oidCertTypeX509, Data: c.Raw})
		if err != nil {
			return nil, err
		}
		bag := safeBag{ID: oidCertBag, Value: asn1.RawValue{FullBytes: explicit0(cb)}}
		if i == 0 {
			bag.Attributes = []attribute{localKeyID}
		}
		certBags = append(certBags, bag)
	}
	certSafe, err := asn1.Marshal(certBags)
	if err != nil {
		return nil, err
	}
	certAlg, certCipher, err := pbeEncrypt(certSafe, pw)
	if err != nil {
		return nil, err
	}
	ed, err := asn1.Marshal(encryptedData{Version: 0, EncryptedContentInfo: encryptedContentInfo{
		ContentType: oidData, ContentEncryptionAlgorithm: certAlg, EncryptedContent: certCipher}})
	if err != nil {
		return nil, err
	}

	// Key: a pkcs8ShroudedKeyBag in a plain data SafeContents.
	keyAlg, keyCipher, err := pbeEncrypt(pkcs8Key, pw)
	if err != nil {
		return nil, err
	}
	epki, err := asn1.Marshal(encryptedPrivateKeyInfo{AlgorithmIdentifier: keyAlg, EncryptedData: keyCipher})
	if err != nil {
		return nil, err
	}
	keySafe, err := asn1.Marshal([]safeBag{{ID: oidKeyBag8Shrouded, Value: asn1.RawValue{FullBytes: explicit0(epki)},
		Attributes: []attribute{localKeyID}}})
	if err != nil {
		return nil, err
	}
	keySafeOctets, err := asn1.Marshal(keySafe)
	if err != nil {
		return nil, err
	}

	authSafe, err := asn1.Marshal([]contentInfo{
		{ContentType: oidEncryptedData, Content: asn1.RawValue{FullBytes: explicit0(ed)}},
		{ContentType: oidData, Content: asn1.RawValue{FullBytes: explicit0(keySafeOctets)}},
	})
	if err != nil {
		return nil, err
	}

	salt := make([]byte, pkcs12SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	macKey := pbkdf(sha1Sum, 20, 64, salt, pw, pkcs12Iterations, 3, 20)
	mac := hmac.New(sha1.New, macKey)
	mac.Write(authSafe)
	authSafeOctets, err := asn1.Marshal(authSafe)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(pfxPdu{
		Version:  3,
		AuthSafe: contentInfo{ContentType: oidData, Content: asn1.RawValue{FullBytes: explicit0(authSafeOctets)}},
		MacData: macData{Mac: digestInfo{Algorithm: algorithmIdentifier{Algorithm: oidSHA1, Parameters: asn1.NullRawValue},
			Digest: mac.Sum(nil)}, MacSalt: salt, Iterations: pkcs12Iterations},
	})
}

// explicit0 wraps DER in a [0] EXPLICIT tag.
func explicit0(der []byte) []byte {
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der})
	return b
}

func localKeyIDAttr(id []byte) (attribute, error) {
	v, err := asn1.Marshal(id)
	if err != nil {
		return attribute{}, err
	}
	return attribute{ID: oidLocalKeyID, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: v}}, nil
}

// pbeEncrypt encrypts with pbeWithSHAAnd3-KeyTripleDES-CBC (RFC 7292 C).
func pbeEncrypt(plain, pw []byte) (algorithmIdentifier, []byte, error) {
	salt := make([]byte, pkcs12SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return algorithmIdentifier{}, nil, err
	}
	params, err := asn1.Marshal(pbeParams{Salt: salt, Iterations: pkcs12Iterations})
	if err != nil {
		return algorithmIdentifier{}, nil, err
	}
	key := pbkdf(sha1Sum, 20, 64, salt, pw, pkcs12Iterations, 1, 24)
	iv := pbkdf(sha1Sum, 20, 64, salt, pw, pkcs12Iterations, 2, 8)
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return algorithmIdentifier{}, nil, err
	}
	pad := block.BlockSize() - len(plain)%block.BlockSize()
	buf := append(append([]byte{}, plain...), make([]byte, pad)...)
	for i := len(plain); i < len(buf); i++ {
		buf[i] = byte(pad)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(buf, buf)
	return algorithmIdentifier{Algorithm: oidPBEWithSHA3KeyTDES, Parameters: asn1.RawValue{FullBytes: params}}, buf, nil
}

func sha1Sum(in []byte) []byte {
	s := sha1.Sum(in) //nolint:gosec // RFC 7292 KDF
	return s[:]
}

// bmpString encodes a password as RFC 7292 B.1 asks: UTF-16 big endian
// with a two-byte zero terminator.
func bmpString(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2*len(u)+2)
	for _, r := range u {
		out = append(out, byte(r>>8), byte(r))
	}
	return append(out, 0, 0)
}

// pbkdf is the PKCS #12 key derivation function of RFC 7292 appendix B.2.
// u is the hash output size and v its block size, both in bytes.
func pbkdf(hash func([]byte) []byte, u, v int, salt, password []byte, r int, id byte, size int) []byte {
	D := make([]byte, v)
	for i := range D {
		D[i] = id
	}
	fill := func(in []byte) []byte {
		if len(in) == 0 {
			return nil
		}
		n := v * ((len(in) + v - 1) / v)
		out := make([]byte, n)
		for i := range out {
			out[i] = in[i%len(in)]
		}
		return out
	}
	I := append(fill(salt), fill(password)...)
	c := (size + u - 1) / u
	var A []byte
	one := big.NewInt(1)
	for i := 0; i < c; i++ {
		Ai := hash(append(append([]byte{}, D...), I...))
		for j := 1; j < r; j++ {
			Ai = hash(Ai)
		}
		A = append(A, Ai...)
		if i < c-1 {
			B := make([]byte, v)
			for k := range B {
				B[k] = Ai[k%len(Ai)]
			}
			Bbig := new(big.Int).SetBytes(B)
			Bbig.Add(Bbig, one)
			for j := 0; j < len(I)/v; j++ {
				Ij := new(big.Int).SetBytes(I[j*v : (j+1)*v])
				Ij.Add(Ij, Bbig)
				b := Ij.Bytes()
				// Keep the low v bytes (mod 2^(8v)), left padded.
				if len(b) > v {
					b = b[len(b)-v:]
				}
				blk := I[j*v : (j+1)*v]
				for k := range blk {
					blk[k] = 0
				}
				copy(blk[v-len(b):], b)
			}
		}
	}
	return A[:size]
}
