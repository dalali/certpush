// Package certpush installs TLS certificates onto devices that can't run an
// ACME client themselves: server BMCs, hypervisors, appliances and anything
// reachable over SSH.
//
// Providers live under devices/; run "certpush devices" for the list.
//
// It is meant to sit next to lego (github.com/go-acme/lego): lego obtains the
// certificate, certpush puts it on the device and checks that the device now
// serves it. Each device type is a provider, the way each DNS service is a
// provider in lego.
//
// There are two kinds of device:
//
//   - Uploaders accept a certificate and its private key (Proxmox VE, SSH targets).
//   - CSR devices keep their own private key: they generate a certificate
//     signing request, the CA signs it, and the signed certificate is imported
//     back (Redfish BMCs such as HPE iLO and Lenovo XCC).
package certpush

import (
	"bytes"
	"context"
	"errors"
)

// Certificate is a PEM-encoded certificate with its chain and private key.
type Certificate struct {
	// CertPEM is the leaf certificate, optionally followed by the chain.
	CertPEM []byte
	// ChainPEM holds intermediates when they are kept separate from CertPEM.
	ChainPEM []byte
	// KeyPEM is the private key. Empty for certificates signed from a device CSR.
	KeyPEM []byte
}

// FullChain returns the leaf followed by the chain.
func (c Certificate) FullChain() []byte {
	if len(c.ChainPEM) == 0 {
		return c.CertPEM
	}
	out := append([]byte{}, c.CertPEM...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, c.ChainPEM...)
}

// CSRRequest describes the subject of a certificate signing request that a
// device generates itself.
type CSRRequest struct {
	CommonName       string
	AlternativeNames []string
	Country          string
	State            string
	City             string
	Organization     string
	OrgUnit          string
	// KeyAlgorithm is passed to the device when it supports a choice, for
	// example "TPM_ALG_RSA" with KeyBitLength 2048 on Redfish.
	KeyAlgorithm string
	KeyBitLength int
}

// Device is implemented by every provider.
type Device interface {
	// Name is the provider name, for example "redfish" or "proxmox".
	Name() string
	// Address is the host:port where the device serves HTTPS, used by Verify.
	Address() string
}

// Uploader is a device that accepts a certificate together with its key.
// Install returns nil only when the provider confirms publication; this
// does not establish that the endpoint serves the new leaf or that all
// independent side effects are confirmed. See ErrOutcomeUnknown and
// ErrInstallCleanupIncomplete for non-successful outcomes.
type Uploader interface {
	Device
	Install(ctx context.Context, cert Certificate) error
}

// UploadKeyPolicy optionally declares a restriction on keys generated for an
// upload. It does not constrain keys generated on a CSR device.
type UploadKeyPolicy interface {
	Uploader
	RequiresRSAKey() bool
}

// CSRDevice is a device that generates its own key and CSR.
type CSRDevice interface {
	Device
	// GenerateCSR asks the device for a PEM-encoded CSR.
	GenerateCSR(ctx context.Context, req CSRRequest) ([]byte, error)
	// ImportSigned installs a certificate signed from the device's last CSR.
	// It follows the same outcome contract as Uploader.Install.
	ImportSigned(ctx context.Context, cert Certificate) error
}

// StaleResetter is a device that can be reset when it keeps serving its old
// certificate after an install. Some BMCs (iDRAC, iLO) accept a new
// certificate but only serve it after a management controller reset.
// The renewal flow calls ResetForNewCertificate once, when the device still
// answers with a different certificate after the verify timeout, then checks
// again. A device that can't or mustn't be reset returns ErrNotSupported.
type StaleResetter interface {
	Device
	ResetForNewCertificate(ctx context.Context) error
}

// LoginChecker is a device whose login can be tried without changing
// anything on it. The renewal flow calls CheckLogin before it orders a
// certificate, so a wrong password, an unknown host key or a wrong address
// is reported without using up a certificate.
type LoginChecker interface {
	Device
	CheckLogin(ctx context.Context) error
}

// PreOrderChecker prepares for an order with read-only device checks. It
// includes the login check when applicable. The renewal flow calls it
// instead of CheckLogin, only when it is ready to order a certificate.
type PreOrderChecker interface {
	Device
	CheckBeforeOrder(ctx context.Context, domains []string) error
}

// ErrNotSupported is returned when a device can't perform an operation, for
// example Install on a device that only works with its own CSR.
var ErrNotSupported = errors.New("certpush: operation not supported by this device")

// ErrOutcomeUnknown is wrapped by an Install or ImportSigned error whose
// device answer doesn't say whether the change took effect: an answer that
// can't be read, or a confirmation that is missing. The renewal flow then
// treats the outcome as open, not as a failure the device reported, and goes
// by what the device serves. A provider wraps it only where the device gave
// no clear refusal of that operation. Do not blindly replay a mutation
// whose outcome is unknown. Plain errors retain the legacy definite-failure
// default; the renewal flow also treats HTTPStatus() int values 502/503/504,
// cancellation, timeouts, recognized dropped connections and missing SSH
// exit status as ambiguous unless the provider positively establishes a
// definitive refusal with DeviceRefused(). An HTTP or SSH status alone is
// not such a marker. Preserve typed causes with safe error wrappers.
// Explicit unknown takes precedence over any refusal marker.
var ErrOutcomeUnknown = errors.New("certpush: the device's answer doesn't say whether the change took effect")

// ErrInstallCleanupIncomplete marks a provider's acknowledged primary
// publication followed by incomplete or unconfirmed cleanup. It is a
// non-success result, neither a refusal of publication nor proof that TLS
// serves the new leaf. Inspect cleanup separately; do not blindly replay
// publication or cleanup. Wrap this marker only after acknowledged primary
// publication, never alongside an earlier primary failure. In renewal
// this retains pending verification when enabled; later leaf reconciliation
// cannot establish cleanup success. Explicit ErrOutcomeUnknown takes precedence.
var ErrInstallCleanupIncomplete = errors.New("certpush: publication acknowledged, cleanup incomplete; check cleanup manually")

// SplitLeaf splits PEM data into the first certificate and the rest.
func SplitLeaf(chainPEM []byte) (leaf, rest []byte) {
	const end = "-----END CERTIFICATE-----"
	i := bytes.Index(chainPEM, []byte(end))
	if i < 0 {
		return chainPEM, nil
	}
	cut := i + len(end)
	leaf = append(append([]byte{}, bytes.TrimSpace(chainPEM[:cut])...), '\n')
	rest = bytes.TrimSpace(chainPEM[cut:])
	if len(rest) > 0 {
		rest = append(append([]byte{}, rest...), '\n')
	}
	return leaf, rest
}
