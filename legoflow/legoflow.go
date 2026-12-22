// Package legoflow connects lego and certpush: it obtains a certificate with
// lego's DNS-01 providers and hands it to a certpush device. For CSR devices
// it asks the device for a CSR and has lego sign that CSR, so the private key
// never leaves the device.
package legoflow

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns"
	"github.com/go-acme/lego/v4/registration"

	"github.com/dalali/certpush"
)

// Options configures one run.
type Options struct {
	// Email is the ACME account email.
	Email string
	// Domains are the names on the certificate; the first is the common name.
	Domains []string
	// DNSProvider is a lego DNS provider name, for example "cloudflare".
	// It reads its credentials from lego's usual environment variables.
	DNSProvider string
	// CADirURL defaults to Let's Encrypt production.
	CADirURL string
	// AcceptTOS must be true: it records that the person running certpush
	// agrees to the CA's terms of service.
	AcceptTOS bool
	// StateDir keeps the ACME account key. Defaults to ~/.certpush.
	StateDir string
	// KeyType for upload devices. Defaults to RSA 2048, which every device
	// in this project accepts (some, like APC NMC2, reject ECDSA).
	KeyType certcrypto.KeyType
	// CSR fields for CSR devices beyond the domains.
	CSR certpush.CSRRequest
	// Verify checks that the device serves the new certificate afterwards.
	Verify        bool
	VerifyTimeout time.Duration
}

type user struct {
	email string
	reg   *registration.Resource
	key   crypto.PrivateKey
}

func (u *user) GetEmail() string                        { return u.email }
func (u *user) GetRegistration() *registration.Resource { return u.reg }
func (u *user) GetPrivateKey() crypto.PrivateKey        { return u.key }

func accountKey(dir, email string) (crypto.PrivateKey, error) {
	path := filepath.Join(dir, "accounts", email+".key")
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("legoflow: bad account key in %s", path)
		}
		return certcrypto.ParsePEMPrivateKey(data)
	}
	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, certcrypto.PEMEncode(key), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func newClient(o Options) (*lego.Client, error) {
	if !o.AcceptTOS {
		return nil, errors.New("legoflow: you must accept the CA's terms of service (--accept-tos)")
	}
	if o.Email == "" || len(o.Domains) == 0 || o.DNSProvider == "" {
		return nil, errors.New("legoflow: email, at least one domain and a DNS provider are required")
	}
	dir := o.StateDir
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(home, ".certpush")
	}
	key, err := accountKey(dir, o.Email)
	if err != nil {
		return nil, err
	}
	u := &user{email: o.Email, key: key}
	cfg := lego.NewConfig(u)
	if o.CADirURL != "" {
		cfg.CADirURL = o.CADirURL
	}
	cfg.Certificate.KeyType = o.KeyType
	if cfg.Certificate.KeyType == "" {
		cfg.Certificate.KeyType = certcrypto.RSA2048
	}
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	provider, err := dns.NewDNSChallengeProviderByName(o.DNSProvider)
	if err != nil {
		return nil, err
	}
	if err := client.Challenge.SetDNS01Provider(provider); err != nil {
		return nil, err
	}
	reg, err := client.Registration.ResolveAccountByKey()
	if err != nil {
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("legoflow: register account: %w", err)
		}
	}
	u.reg = reg
	return client, nil
}

// Run obtains a certificate and installs it on the device.
func Run(ctx context.Context, dev certpush.Device, o Options) (certpush.Certificate, error) {
	client, err := newClient(o)
	if err != nil {
		return certpush.Certificate{}, err
	}
	var out certpush.Certificate
	switch d := dev.(type) {
	case certpush.CSRDevice:
		req := o.CSR
		req.CommonName = o.Domains[0]
		req.AlternativeNames = o.Domains
		csrPEM, err := d.GenerateCSR(ctx, req)
		if err != nil {
			return out, err
		}
		csr, err := parseCSR(csrPEM)
		if err != nil {
			return out, err
		}
		res, err := client.Certificate.ObtainForCSR(certificate.ObtainForCSRRequest{CSR: csr, Bundle: true})
		if err != nil {
			return out, fmt.Errorf("legoflow: obtain: %w", err)
		}
		out = certpush.Certificate{CertPEM: res.Certificate}
		if err := d.ImportSigned(ctx, out); err != nil {
			return out, err
		}
	case certpush.Uploader:
		res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: o.Domains, Bundle: true})
		if err != nil {
			return out, fmt.Errorf("legoflow: obtain: %w", err)
		}
		out = certpush.Certificate{CertPEM: res.Certificate, KeyPEM: res.PrivateKey}
		if err := d.Install(ctx, out); err != nil {
			return out, err
		}
	default:
		return out, fmt.Errorf("legoflow: device %s supports neither upload nor CSR", dev.Name())
	}
	if o.Verify {
		timeout := o.VerifyTimeout
		if timeout == 0 {
			timeout = 3 * time.Minute
		}
		vctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := certpush.Verify(vctx, dev.Address(), o.Domains[0], out.CertPEM); err != nil {
			return out, err
		}
	}
	return out, nil
}

func parseCSR(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("legoflow: device returned a CSR that is not PEM")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}
