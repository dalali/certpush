// Package rootca completes a certificate chain with its CA's root
// certificate, for the devices that want the whole chain. ACME CAs leave the
// root out.
package rootca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// Complete returns what is missing after the last certificate of certs up to
// the root, and says whether the chain is whole with it. The root comes from
// file, a PEM file (may be empty), or else from roots, the certificates this
// machine trusts when nil. A file that can't be read is an error; a root that
// isn't found is not.
func Complete(certs []*x509.Certificate, file string, roots *x509.CertPool) (add []*x509.Certificate, whole bool, err error) {
	var own []*x509.Certificate
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, false, fmt.Errorf("read the root file: %w", err)
		}
		for {
			var b *pem.Block
			if b, data = pem.Decode(data); b == nil {
				break
			}
			if c, err := x509.ParseCertificate(b.Bytes); b.Type == "CERTIFICATE" && err == nil {
				own = append(own, c)
			}
		}
		if len(own) == 0 {
			return nil, false, errors.New("the root file has no readable PEM certificate")
		}
	}
	if len(certs) == 0 {
		return nil, true, nil
	}
	last := certs[len(certs)-1]
	if selfSigned(last) {
		return nil, true, nil
	}
	for _, c := range own {
		// The name too: two roots can share one key.
		if selfSigned(c) && bytes.Equal(c.RawSubject, last.RawIssuer) && last.CheckSignatureFrom(c) == nil {
			return []*x509.Certificate{c}, true, nil
		}
	}
	paths, err := last.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil, false, nil // The device decides.
	}
	for _, p := range paths {
		if selfSigned(p[len(p)-1]) {
			return p[1:], true, nil
		}
	}
	return nil, false, nil
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}
