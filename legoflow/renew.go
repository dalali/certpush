package legoflow

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certificate"

	"github.com/dalali/certpush"
)

// Decision says whether a run should get a new certificate, and why.
type Decision struct {
	// Renew is true when a new certificate should be obtained now.
	Renew bool
	// Reason explains the decision in a line, for logs.
	Reason string
	// ReplacesCertID is the ARI identifier of the certificate being
	// replaced, sent with the new order so the CA knows which one it
	// replaces. Empty when the CA gave no renewal info for it.
	ReplacesCertID string
}

// renewalInfoFunc asks the CA for its renewal info (ARI, RFC 9773) about
// a certificate.
type renewalInfoFunc func(*x509.Certificate) (*certificate.RenewalInfoResponse, error)

// decide reports whether current needs replacing at now. The CA's renewal
// info comes first: it can ask for an early renewal, for example before a
// revocation. Without it, renewal is due once a third of the lifetime is
// left (half, for certificates of 10 days or less), as lego renew does.
func decide(now time.Time, current *x509.Certificate, domains []string, ari renewalInfoFunc) Decision {
	if current == nil {
		return Decision{Renew: true, Reason: "no current certificate"}
	}
	for _, d := range domains {
		if err := current.VerifyHostname(d); err != nil {
			return Decision{Renew: true, Reason: fmt.Sprintf("current certificate doesn't cover %s", d)}
		}
	}
	if !now.Before(current.NotAfter) {
		return Decision{Renew: true, Reason: "current certificate has expired"}
	}
	if ari != nil {
		info, err := ari(current)
		if err == nil && info != nil {
			id, idErr := certificate.MakeARICertID(current)
			if idErr != nil {
				id = ""
			}
			if at := info.ShouldRenewAt(now, 0); at != nil {
				reason := "the CA's renewal info says to renew now"
				if info.ExplanationURL != "" {
					reason += " (" + info.ExplanationURL + ")"
				}
				return Decision{Renew: true, Reason: reason, ReplacesCertID: id}
			}
			return Decision{Reason: fmt.Sprintf("not due: the CA suggests renewing between %s and %s",
				info.SuggestedWindow.Start.UTC().Format(time.RFC3339), info.SuggestedWindow.End.UTC().Format(time.RFC3339))}
		}
	}
	lifetime := current.NotAfter.Sub(current.NotBefore)
	divisor := int64(3)
	if lifetime <= 10*24*time.Hour {
		divisor = 2
	}
	due := current.NotAfter.Add(-time.Duration(lifetime.Nanoseconds() / divisor))
	if !now.Before(due) {
		return Decision{Renew: true, Reason: fmt.Sprintf("due: expires %s", current.NotAfter.UTC().Format(time.RFC3339))}
	}
	return Decision{Reason: fmt.Sprintf("not due until %s (no renewal info from the CA)", due.UTC().Format(time.RFC3339))}
}

// pickCurrent chooses which certificate counts as the device's current one:
// what the device serves, compared with what certpush last installed.
// A device that was reset or had its certificate replaced by hand shows up
// here, so it gets a new certificate instead of waiting for the old one to
// age out.
func pickCurrent(stored, served *x509.Certificate, servedErr error, domains []string) (*x509.Certificate, string) {
	if servedErr != nil || served == nil {
		// Can't see the device right now: go by what was installed last.
		return stored, ""
	}
	if stored != nil && bytes.Equal(stored.Raw, served.Raw) {
		return stored, ""
	}
	if len(domains) > 0 && served.VerifyHostname(domains[0]) == nil {
		return served, ""
	}
	return nil, "the device serves a different certificate than the last one installed"
}

func statePath(dir string, domains []string) string {
	name := strings.ReplaceAll(domains[0], "*", "_")
	return filepath.Join(dir, "certs", name+".pem")
}

func loadStored(dir string, domains []string) *x509.Certificate {
	data, err := os.ReadFile(statePath(dir, domains))
	if err != nil {
		return nil
	}
	leaf, err := certpush.LeafFromPEM(data)
	if err != nil {
		return nil
	}
	return leaf
}

func saveStored(dir string, domains []string, certPEM []byte) error {
	path := statePath(dir, domains)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, certPEM, 0o600)
}

// currentCertificate looks at what the device serves and what was installed
// last, and returns the certificate a renewal decision should be based on.
func currentCertificate(ctx context.Context, dev certpush.Device, dir string, domains []string) (*x509.Certificate, string) {
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	served, err := certpush.Served(sctx, dev.Address(), domains[0])
	return pickCurrent(loadStored(dir, domains), served, err, domains)
}

func stateDir(o Options) (string, error) {
	if o.StateDir != "" {
		return o.StateDir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".certpush"), nil
}
