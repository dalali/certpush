// Package legoflow connects lego and certpush: it obtains a certificate with
// lego's DNS-01 providers and hands it to a certpush device. For CSR devices
// it asks the device for a CSR and has lego sign that CSR, so the private key
// never leaves the device.
package legoflow

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns"
	"github.com/go-acme/lego/v4/registration"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/idna"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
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
	// DNSResolvers, when set, are the DNS servers (host:port) lego asks to
	// see the challenge record, like lego's --dns.resolvers. Useful with
	// split-horizon DNS.
	DNSResolvers []string
	// DNSSkipAuthoritativeCheck skips lego's check that every authoritative
	// name server has the record, like lego's --dns.propagation-disable-ans.
	DNSSkipAuthoritativeCheck bool
	// DNSPropagationWait waits this long, once, after lego's propagation
	// check has seen the record and before the CA is told to look. Some DNS
	// hosts (deSEC among them) answer from many servers that take a while to
	// agree, and a CA that validates from several places (Let's Encrypt
	// does) can see the record missing on one of them. Unlike lego's
	// --dns.propagation-wait, which sleeps before every poll, the wait
	// happens once per record, after the normal checks pass, so it doesn't
	// stretch each poll or eat into lego's propagation timeout.
	DNSPropagationWait time.Duration
	// CADirURL defaults to Let's Encrypt production.
	CADirURL string
	// AcceptTOS must be true: it records that the person running certpush
	// agrees to the CA's terms of service.
	AcceptTOS bool
	// StateDir keeps the ACME account key, the last certificate issued and
	// installed for each device, and recent failures. Defaults to ~/.certpush.
	StateDir string
	// Force gets a new certificate even when the current one isn't due, and
	// skips the wait after earlier failures.
	Force bool
	// KeyType for upload devices. Defaults to RSA 2048, which every device
	// in this project accepts (some, like APC NMC2, reject ECDSA).
	KeyType certcrypto.KeyType
	// CSR fields for CSR devices beyond the domains.
	CSR certpush.CSRRequest
	// Verify checks that the device serves the new certificate afterwards.
	Verify bool
	// VerifyTimeout defaults to three minutes when zero. It cannot be negative.
	// Reconciliation of a previously unverified leaf requires a timeout
	// longer than certpush.VerificationSettleWindow.
	VerifyTimeout time.Duration
}

// KeyTypes maps the key type names the CLI accepts to lego's key types.
var KeyTypes = map[string]certcrypto.KeyType{
	"rsa2048": certcrypto.RSA2048,
	"rsa3072": certcrypto.RSA3072,
	"rsa4096": certcrypto.RSA4096,
	"ec256":   certcrypto.EC256,
	"ec384":   certcrypto.EC384,
}

// ParseKeyType turns a name such as "rsa2048" or "ec256" into a lego key type.
func ParseKeyType(name string) (certcrypto.KeyType, error) {
	if kt, ok := KeyTypes[strings.ToLower(strings.TrimSpace(name))]; ok {
		return kt, nil
	}
	return "", fmt.Errorf("legoflow: unknown key type %q (use rsa2048, rsa3072, rsa4096, ec256 or ec384)", name)
}

func validKeyType(kt certcrypto.KeyType) bool {
	for _, v := range KeyTypes {
		if v == kt {
			return true
		}
	}
	return false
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
	if strings.ContainsAny(email, "/\\\x00") || strings.Contains(email, "..") {
		return nil, fmt.Errorf("legoflow: %q is not a usable account email", email)
	}
	path := filepath.Join(dir, "accounts", email+".key")
	_, err := os.ReadFile(path)
	switch {
	case err == nil:
		return readAccountKey(path)
	case !errors.Is(err, os.ErrNotExist):
		// Don't make a new account because the old key couldn't be read.
		return nil, fmt.Errorf("legoflow: read account key: %w", err)
	}
	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Write the whole key to a file of its own, then link it into place,
	// which fails if a key is already there: a crash or a full disk can't
	// leave a half-written key, and of two first runs at once (timers that
	// share the state folder), the second uses the key the first kept.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(certcrypto.PEMEncode(key)); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("legoflow: write account key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("legoflow: write account key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("legoflow: write account key: %w", err)
	}
	if err := linkFile(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			// Another run kept its key first: use that one. Read it once;
			// a path that exists but can't be read (a link to a missing
			// file) is an error, not a reason to start over.
			return readAccountKey(path)
		}
		// A file system without hard links (FAT, some network shares):
		// take a lock file, then rename the whole key into place, so the
		// final path never holds part of a key.
		return keyWithoutLinks(tmp.Name(), path, key)
	}
	return key, nil
}

// linkFile is os.Link; tests stand in a file system without hard links.
var linkFile = os.Link

// lockWait is how long a run waits for another run's account key while that
// run holds the lock file.
var lockWait = 30 * time.Second

// keyWithoutLinks saves the key in tmp at path where hard links aren't
// available. A lock file made with O_EXCL lets one run at a time decide;
// that run keeps a key already there, or renames tmp into place, which never
// leaves a half-written key at path. A run that finds the lock waits for the
// key to show up, for up to lockWait. It never takes the lock over: its
// holder may be alive and slow (a network share), and two runs saving keys
// would leave each with a different one. A lock still there after the wait
// is reported, for the user to remove once no other run uses the folder.
func keyWithoutLinks(tmp, path string, key crypto.PrivateKey) (crypto.PrivateKey, error) {
	lock := path + ".lock"
	deadline := time.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			f.Close()
			defer os.Remove(lock)
			if _, err := os.Lstat(path); err == nil {
				return readAccountKey(path)
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("legoflow: read account key: %w", err)
			}
			if err := os.Rename(tmp, path); err != nil {
				return nil, fmt.Errorf("legoflow: save account key: %w", err)
			}
			return key, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("legoflow: save account key: %w", err)
		}
		// Another run holds the lock: use its key once it's in place.
		if _, err := os.Lstat(path); err == nil {
			return readAccountKey(path)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("legoflow: save account key: %s is held by another run, or was left by one that stopped; "+
				"if no other certpush run uses this state folder, remove it and run again", lock)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// readAccountKey reads the key another run kept. Without hard links that
// run may still be writing it, so an incomplete key is read again for up to
// a second before it counts as bad.
func readAccountKey(path string) (crypto.PrivateKey, error) {
	for try := 0; ; try++ {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("legoflow: read account key: %w", err)
		}
		if block, _ := pem.Decode(data); block != nil {
			return certcrypto.ParsePEMPrivateKey(data)
		}
		if try == 10 {
			return nil, fmt.Errorf("legoflow: bad account key in %s", path)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// acmeClient is the part of lego's client a run uses. Tests replace it.
type acmeClient interface {
	RenewalInfo(*x509.Certificate) (*certificate.RenewalInfoResponse, error)
	Obtain(certificate.ObtainRequest) (*certificate.Resource, error)
	ObtainForCSR(certificate.ObtainForCSRRequest) (*certificate.Resource, error)
}

type legoClient struct{ c *lego.Client }

func (l legoClient) RenewalInfo(c *x509.Certificate) (*certificate.RenewalInfoResponse, error) {
	return l.c.Certificate.GetRenewalInfo(certificate.RenewalInfoRequest{Cert: c})
}

func (l legoClient) Obtain(r certificate.ObtainRequest) (*certificate.Resource, error) {
	return l.c.Certificate.Obtain(r)
}

func (l legoClient) ObtainForCSR(r certificate.ObtainForCSRRequest) (*certificate.Resource, error) {
	return l.c.Certificate.ObtainForCSR(r)
}

// newClient is a variable so tests can run without a CA.
var newClient = func(ctx context.Context, o Options, dir string) (acmeClient, error) {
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
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	provider, err := dns.NewDNSChallengeProviderByName(o.DNSProvider)
	if err != nil {
		return nil, err
	}
	var dnsOpts []dns01.ChallengeOption
	if len(o.DNSResolvers) > 0 {
		dnsOpts = append(dnsOpts, dns01.AddRecursiveNameservers(dns01.ParseNameservers(o.DNSResolvers)))
	}
	if o.DNSSkipAuthoritativeCheck {
		dnsOpts = append(dnsOpts, dns01.DisableAuthoritativeNssPropagationRequirement())
	}
	if o.DNSPropagationWait > 0 {
		dnsOpts = append(dnsOpts, dns01.WrapPreCheck(waitOnceAfterCheck(ctx, o.DNSPropagationWait, func(d time.Duration) error { return sleepCtx(ctx, d) })))
	}
	if err := client.Challenge.SetDNS01Provider(provider, dnsOpts...); err != nil {
		return nil, err
	}
	reg, err := client.Registration.ResolveAccountByKey()
	if err != nil {
		// Register only when the CA says there is no account for this key.
		// Any other error (network, rate limit) stops the run instead.
		if !isProblem(err, "accountDoesNotExist") {
			return nil, fmt.Errorf("legoflow: look up ACME account: %w", err)
		}
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("legoflow: register account: %w", err)
		}
	}
	u.reg = reg
	return legoClient{client}, nil
}

func isProblem(err error, kinds ...string) bool {
	var pd *acme.ProblemDetails
	if !errors.As(err, &pd) {
		return false
	}
	for _, k := range kinds {
		if pd.Type == "urn:ietf:params:acme:error:"+k {
			return true
		}
	}
	return false
}

func checkOptions(o *Options) error {
	if !o.AcceptTOS {
		return errors.New("legoflow: you must accept the CA's terms of service (--accept-tos)")
	}
	if o.Email == "" || len(o.Domains) == 0 || o.DNSProvider == "" {
		return errors.New("legoflow: email, at least one domain and a DNS provider are required")
	}
	if o.VerifyTimeout < 0 {
		return errors.New("legoflow: verification timeout cannot be negative")
	}
	// Certificates hold names in their ASCII form (xn--...), in lower case.
	// Compare and order in that form, or a name with non-ASCII letters would
	// never match its certificate and be ordered again on every run.
	domains := make([]string, len(o.Domains))
	for i, d := range o.Domains {
		a, err := asciiName(d)
		if err != nil {
			return fmt.Errorf("legoflow: %q is not a usable domain name: %w", d, err)
		}
		domains[i] = a
	}
	o.Domains = domains
	if o.DNSPropagationWait < 0 || o.DNSPropagationWait > 30*time.Minute {
		return fmt.Errorf("legoflow: DNS propagation wait %s is out of range (0 to 30m)", o.DNSPropagationWait)
	}
	if o.KeyType == "" {
		o.KeyType = certcrypto.RSA2048
	}
	if !validKeyType(o.KeyType) {
		return fmt.Errorf("legoflow: unsupported key type %q", o.KeyType)
	}
	return nil
}

// asciiName returns a DNS name in the form certificates hold it: ASCII
// (xn-- for non-ASCII labels), lower case, without a trailing dot. A
// leading "*." of a wildcard is kept.
func asciiName(name string) (string, error) {
	name = strings.TrimSpace(name)
	prefix := ""
	if strings.HasPrefix(name, "*.") {
		prefix, name = "*.", name[2:]
	}
	// Plain ASCII names are only lower-cased: the CA decides about them
	// (an underscore is fine with a private CA).
	ascii := true
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if !ascii {
		a, err := idna.Lookup.ToASCII(name)
		if err != nil {
			return "", err
		}
		name = a
	}
	name = strings.TrimSuffix(name, ".")
	for _, label := range strings.Split(name, ".") {
		if label == "" || strings.Contains(label, "*") || strings.ContainsAny(label, " \t\r\n") {
			return "", errors.New("domain has an empty or invalid label")
		}
	}
	return prefix + strings.ToLower(name), nil
}

// Result reports what a run did.
type Result struct {
	// Renewed is true when a new certificate was issued and installed.
	// It can come with an error from the verification step.
	Renewed bool
	// Reason explains why it renewed or not.
	Reason string
	// Certificate is the new certificate, when Renewed is true.
	Certificate certpush.Certificate
	// Notes says what else happened, for example a BMC reset because the
	// device kept serving its old certificate.
	Notes []string
}

// ErrBackoff is wrapped by the error Run returns when it skips a renewal
// because recent attempts failed. Options.Force skips the wait.
var ErrBackoff = errors.New("waiting after earlier failures")

// ErrNotServed is wrapped by the error Run returns when the device still
// doesn't serve a certificate issued for it a few days ago, so getting
// another one wouldn't help. Options.Force gets one anyway.
var ErrNotServed = errors.New("the device doesn't serve the certificate issued for it")

// ErrInstallIncomplete is wrapped when the last install ended with a
// definite failure that is still on record; the served leaf alone does not
// confirm that the configuration was saved or all bindings were updated.
var ErrInstallIncomplete = errors.New("the last install ended with a failure")

// installFailure is the summary of the recorded failed install, or
// "unknown". A later order's error is not that install's.
func installFailure(f *failures) string {
	if f != nil && f.InstallError != "" {
		return f.InstallError
	}
	return "unknown"
}

// notServedGrace is how long after an issue Run waits for the device to
// serve that certificate before it orders another: a week, which keeps a
// device that never takes its certificate within Let's Encrypt's limit of
// five duplicate certificates a week, or half the lifetime of short-lived
// certificates.
func notServedGrace(issued *x509.Certificate) time.Duration {
	g := 7 * 24 * time.Hour
	if half := issued.NotAfter.Sub(issued.NotBefore) / 2; half < g {
		g = half
	}
	return g
}

// urgent reports whether the certificate the device serves needs replacing
// now whatever happened to the last one issued: it has expired, it is in
// the last quarter of its life (three days at most), or the CA asked for it
// to be replaced (its renewal info window is open) and nothing has been
// issued since it. Let's Encrypt opens that window at every ordinary
// renewal, so once a replacement was issued the window says nothing new:
// the pause for a device that doesn't take its certificate holds.
func urgent(now time.Time, served, issued *x509.Certificate, d Decision) bool {
	if served == nil {
		return false
	}
	if d.ReplacesCertID != "" && (issued == nil || !issued.NotBefore.After(served.NotBefore)) {
		return true
	}
	margin := served.NotAfter.Sub(served.NotBefore) / 4
	if margin > 3*24*time.Hour {
		margin = 3 * 24 * time.Hour
	}
	return !now.Before(served.NotAfter.Add(-margin))
}

var errExpiryRecoveryUnavailable = errors.New("one-time expiry recovery is unavailable")

// Claim only at the ACME call, after CSR generation and other preflight.
type expiryRecoveryClient struct {
	acmeClient
	claim func() error
}

func (c expiryRecoveryClient) Obtain(req certificate.ObtainRequest) (*certificate.Resource, error) {
	if err := c.claim(); err != nil {
		return nil, err
	}
	return c.acmeClient.Obtain(req)
}

func (c expiryRecoveryClient) ObtainForCSR(req certificate.ObtainForCSRRequest) (*certificate.Resource, error) {
	if err := c.claim(); err != nil {
		return nil, err
	}
	return c.acmeClient.ObtainForCSR(req)
}

func unconfirmedDeferredInstall() (Result, error) {
	return Result{Reason: "an earlier install failed and its replacement is unconfirmed"}, fmt.Errorf(
		"legoflow: %w: an earlier certificate install failed; the issued replacement has not been confirmed as served", ErrInstallIncomplete)
}

func unconfirmedVerification() (Result, error) {
	return Result{Reason: "the last issued certificate has not been verified"}, fmt.Errorf(
		"legoflow: %w: the last issued certificate has not been verified as served; check the device before retrying", ErrNotServed)
}

func notServingIssued(dev certpush.Device, issued *x509.Certificate) (Result, error) {
	return Result{Reason: "the device doesn't serve the certificate issued for it"}, fmt.Errorf(
		"legoflow: %w: a certificate (serial %s) was issued at %s, but %s still serves another one; check the device, then run with --force to get a new one",
		ErrNotServed, issued.SerialNumber, issued.NotBefore.UTC().Format(time.RFC3339), dev.Address())
}

func unconfirmedInstall(f *failures, probeUnavailable bool) (Result, error) {
	observation := "the device serves a different certificate"
	if probeUnavailable {
		observation = "cannot determine which certificate the device serves"
	}
	return Result{Reason: "the last install ended with a failure"}, fmt.Errorf(
		"legoflow: %w: %s; the failed install (%s) is still on record; check the device before running with --force",
		ErrInstallIncomplete, observation, installFailure(f))
}

// Run checks whether the device's certificate is due for renewal and, if it
// is, obtains a new one and installs it. It is meant to run often (twice a
// day, as Let's Encrypt suggests): it asks the CA for its renewal info (ARI)
// each time, so an early renewal the CA asks for, for example before a
// revocation, is picked up within hours, and otherwise renews once a third
// of the lifetime is left.
//
// Failed attempts are recorded in the state directory and retried after
// growing waits (1, 10 and 100 minutes, then once a day), longer if the CA
// sent Retry-After with a rate limit, so a broken setup doesn't keep
// ordering certificates. Before an order, a certpush.LoginChecker device is
// asked to try its login; if that fails, nothing is ordered or recorded.
// Runs sharing a state directory and HTTPS endpoint cannot overlap, even
// with different domains or CA settings. Use one state directory and the
// same configured endpoint for each scheduler that manages the device.
func Run(ctx context.Context, dev certpush.Device, o Options) (Result, error) {
	if err := checkOptions(&o); err != nil {
		return Result{}, err
	}
	// A run stopped before it starts orders nothing and records nothing.
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("legoflow: the run was stopped before it started, so nothing was ordered: %w", err)
	}
	// A CSR device makes its own key, even if it also supports uploads.
	// Validate upload options before touching state or creating an ACME client,
	// including on forced runs, so a corrected invocation can retry right away.
	if _, csr := dev.(certpush.CSRDevice); !csr {
		if policy, ok := dev.(certpush.UploadKeyPolicy); ok && policy.RequiresRSAKey() {
			switch o.KeyType {
			case certcrypto.RSA2048, certcrypto.RSA3072, certcrypto.RSA4096:
			default:
				return Result{}, fmt.Errorf("legoflow: %s takes RSA keys only; use an RSA key type (for example rsa2048)", dev.Name())
			}
		}
	}
	dir, err := stateDir(o)
	if err != nil {
		return Result{}, err
	}
	lock, err := lockDevice(dir, dev.Address())
	if err != nil {
		return Result{}, err
	}
	defer lock.Close()
	st := newState(dir, dev, o.Domains, o.CADirURL)
	now := timeNow()

	f, err := st.readFailures()
	if err != nil {
		return Result{}, fmt.Errorf("legoflow: no certificate was ordered: %w", err)
	}
	if !o.Force {
		if f != nil && now.Before(f.NextTry) {
			return Result{Reason: "waiting after earlier failures"}, fmt.Errorf(
				"legoflow: %w: %d failed attempt(s), the last at %s (%s; the full error was shown by that run); next try after %s, or use --force",
				ErrBackoff, f.Count, f.Last.UTC().Format(time.RFC3339), f.LastError, f.NextTry.UTC().Format(time.RFC3339))
		}
	}

	// An unreadable verification marker is not the same as no pending
	// install. Neither --force nor disabling verification can resolve it.
	marker, err := st.loadPendingVerification()
	if err != nil {
		return Result{}, fmt.Errorf("legoflow: %w", err)
	}

	installed, _, err := st.readStateLeaf("certs", errInstalledState)
	if err != nil {
		return Result{}, fmt.Errorf("legoflow: no certificate was ordered: %w", err)
	}
	issued, issuedPEM, err := st.readStateLeaf("issued", errIssuedState)
	if err != nil {
		return Result{}, fmt.Errorf("legoflow: no certificate was ordered: %w", err)
	}

	d := Decision{Renew: true, Reason: "forced"}
	var cur current
	var recoverExpiry bool
	if !o.Force {
		cur, err = currentCertificate(ctx, dev, st, o.Domains, marker, f, installed, issued, issuedPEM)
		if err != nil {
			return Result{}, fmt.Errorf("legoflow: certificate discovery stopped before ordering: %w", err)
		}
		if len(cur.reconcilePEM) != 0 {
			// A single matching handshake is only a candidate. Do not
			// persist it or make a renewal decision until it settles.
			if err := confirmReconciledLeaf(ctx, dev, o, cur.reconcilePEM); err != nil {
				return Result{}, err
			}
		}
		if cur.installDeferred && len(cur.reconcilePEM) == 0 {
			return unconfirmedDeferredInstall()
		}
		if cur.verifyPending && cur.probeUnavailable {
			if cur.installFailed {
				return unconfirmedInstall(f, true)
			}
			return unconfirmedVerification()
		}
	}
	client, err := newClient(ctx, o, dir)
	if err != nil {
		return Result{}, err
	}
	if !o.Force {
		_, csrDev := dev.(certpush.CSRDevice)
		d = decide(now, cur.cert, o.Domains, client.RenewalInfo, csrDev)
		if err := ctx.Err(); err != nil {
			return Result{}, fmt.Errorf("legoflow: renewal decision stopped before ordering: %w", err)
		}
		if d.Renew && cur.why != "" {
			d.Reason = cur.why
		}
		// The device doesn't serve what was issued for it a few days ago,
		// most often because an install step needs a hand (a restart, a
		// selection in its GUI). Another certificate wouldn't help, unless
		// what the device serves now is about to expire or the CA asked
		// for it to be replaced.
		// A staging certificate under the default CA gets no such grace: it
		// must not hold up the production one.
		stagingIssued := cur.issued != nil && st.defaultCA && issuedByStaging(cur.issued)
		if !cur.installDeferred && d.Renew && cur.issued != nil && !stagingIssued && cur.servedOther && now.Sub(cur.issued.NotBefore) < notServedGrace(cur.issued) && (cur.observedExpired || !urgent(now, cur.cert, cur.issued, d)) {
			again := decide(now, cur.issued, o.Domains, client.RenewalInfo, csrDev)
			if err := ctx.Err(); err != nil {
				return Result{}, fmt.Errorf("legoflow: renewal decision stopped before ordering: %w", err)
			}
			if !again.Renew {
				if cur.installFailed && (cur.probeUnavailable || cur.expiredRecovery == nil) {
					return unconfirmedInstall(f, cur.probeUnavailable)
				}
				if cur.expiredRecovery == nil {
					return notServingIssued(dev, cur.issued)
				}
				recoverExpiry = true
			}
		}
	}
	var recordErr error
	if len(cur.reconcilePEM) != 0 {
		if err := ctx.Err(); err != nil {
			return Result{}, fmt.Errorf("legoflow: renewal decision stopped before recording the installed certificate: %w", err)
		}
		if recordErr = st.saveInstalled(cur.reconcilePEM); recordErr == nil {
			if !cur.verifyPending {
				st.clearPendingVerification()
			}
			if !cur.installFailed && !cur.installDeferred {
				st.clearFailures()
			}
		}
	}
	if cur.installDeferred {
		result, err := unconfirmedDeferredInstall()
		if recordErr != nil {
			err = errors.Join(err, fmt.Errorf("couldn't record the observed certificate: %w", recordErr))
		}
		return result, err
	}
	if !d.Renew {
		if err := ctx.Err(); err != nil {
			return Result{}, fmt.Errorf("legoflow: renewal decision stopped before ordering: %w", err)
		}
		if cur.installFailed && (cur.probeUnavailable || cur.servedOther) {
			return unconfirmedInstall(f, cur.probeUnavailable)
		}
		if cur.installFailed {
			// Not cleared: the failure stays on record and is reported on
			// every run until a forced run installs again.
			return Result{Reason: "the last install ended with a failure"}, fmt.Errorf(
				"legoflow: %w: %s serves the certificate issued at %s (serial %s), but its install ended with a failure (%s); check the device (saved configuration, chain, bindings), then run with --force",
				ErrInstallIncomplete, dev.Address(), cur.issued.NotBefore.UTC().Format(time.RFC3339), cur.issued.SerialNumber, installFailure(f))
		}
		if cur.verifyPending {
			return unconfirmedVerification()
		}
		if recordErr != nil {
			return Result{Reason: d.Reason}, fmt.Errorf("legoflow: %s serves the certificate issued for it, but recording it as installed in %s failed: %w", dev.Address(), st.dir, recordErr)
		}
		// Nothing due and nothing wrong: earlier failures no longer count.
		st.clearFailures()
		return Result{Reason: d.Reason}, nil
	}

	if recoverExpiry {
		if err := ctx.Err(); err != nil {
			return Result{Reason: d.Reason}, fmt.Errorf("legoflow: the run was stopped before the order, so nothing was ordered: %w", err)
		}
		if !st.expiryRecoveryAvailable(cur.expiredRecovery) {
			return notServingIssued(dev, cur.issued)
		}
	}
	// Check that the state folder takes a write before ordering: a full disk
	// or a wrong owner would otherwise throw away every certificate ordered
	// and leave no record to wait on.
	if err := st.checkWritable(); err != nil {
		return Result{Reason: d.Reason}, fmt.Errorf("legoflow: the state folder %s can't be written, so no certificate was ordered: %w", dir, err)
	}
	if o.Verify {
		if err := checkStateTarget(st.path("pending-verification", ".pem")); err != nil {
			return Result{Reason: d.Reason}, fmt.Errorf("legoflow: the verification state can't be written, so no certificate was ordered: %w", err)
		}
	}
	// Try the login first where the device can: a wrong password or an unknown
	// host key would otherwise use up a certificate. Nothing was ordered, so
	// this isn't recorded as a failed attempt, and the next run tries again.
	if pc, ok := dev.(certpush.PreOrderChecker); ok {
		if err := checkBeforeOrder(ctx, pc, o.Domains); err != nil {
			return Result{Reason: d.Reason}, fmt.Errorf("legoflow: device pre-order check failed, so no certificate was ordered: %w", err)
		}
	} else if lc, ok := dev.(certpush.LoginChecker); ok {
		lctx, cancel := context.WithTimeout(ctx, loginTimeout)
		err := lc.CheckLogin(lctx)
		cancel()
		if err != nil {
			return Result{Reason: d.Reason}, fmt.Errorf("legoflow: couldn't log in to the device, so no certificate was ordered: %w", err)
		}
	}
	// Stopped while it got ready (the device check, the login): nothing was
	// ordered, so nothing is recorded either.
	if err := ctx.Err(); err != nil {
		return Result{Reason: d.Reason}, fmt.Errorf("legoflow: the run was stopped before the order, so nothing was ordered: %w", err)
	}
	if recoverExpiry {
		client = expiryRecoveryClient{acmeClient: client, claim: func() error {
			return st.claimExpiredRecovery(ctx, cur.expiredRecovery)
		}}
		d.Reason = "the observed certificate recently expired"
	}
	res, err := renew(ctx, client, dev, o, d, st)
	if errors.Is(err, errExpiryRecoveryUnavailable) {
		return notServingIssued(dev, cur.issued)
	}
	if errors.Is(err, errNotOrdered) {
		return res, fmt.Errorf("legoflow: %w", err)
	}
	if err != nil {
		if ferr := st.recordFailure(timeNow(), err); ferr != nil {
			err = fmt.Errorf("%w (also couldn't record the failure: %v)", err, ferr)
		}
		return res, err
	}
	st.clearFailures()
	return res, nil
}

// deviceAnswered reports whether err carries an answer the device gave: an
// HTTP status, command exit status, or explicitly typed refusal.
func deviceAnswered(err error) bool {
	var hs devmsg.HTTPStatuser
	var exit *ssh.ExitError
	var refusal interface{ DeviceRefused() }
	return (errors.As(err, &hs) && !gatewayAnswer(err)) || errors.As(err, &exit) || errors.As(err, &refusal)
}

// gatewayAnswer tells whether err carries HTTP 502, 503 or 504. A proxy or
// load balancer in front of the device can answer so without the device's
// word, so such an answer says nothing about whether the change took effect.
func gatewayAnswer(err error) bool {
	var hs devmsg.HTTPStatuser
	if !errors.As(err, &hs) {
		return false
	}
	switch hs.HTTPStatus() {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// errNotOrdered marks a run stopped before its first order: it isn't a
// failed attempt, so it isn't recorded.
var errNotOrdered = errors.New("the run was stopped before the order, so nothing was ordered")

// loginTimeout bounds the login tried before an order.
const loginTimeout = time.Minute

func checkBeforeOrder(ctx context.Context, pc certpush.PreOrderChecker, domains []string) error {
	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	return pc.CheckBeforeOrder(ctx, domains)
}

func renew(ctx context.Context, client acmeClient, dev certpush.Device, o Options, d Decision, st *state) (Result, error) {
	// Discovery may have cleared a reconciled marker. Read the remaining
	// marker before ordering so only current state can be restored.
	prior, err := st.loadPendingVerification()
	if err != nil {
		return Result{Reason: d.Reason}, fmt.Errorf("%w: %w", errNotOrdered, err)
	}
	if err := st.bindLegacyInstallFailure(); err != nil {
		return Result{Reason: d.Reason}, fmt.Errorf("%w: couldn't preserve earlier install failure: %w", errNotOrdered, err)
	}
	if err := st.deferInstall(); err != nil {
		return Result{Reason: d.Reason}, fmt.Errorf("%w: couldn't preserve earlier install failure: %w", errNotOrdered, err)
	}
	out, err := obtain(ctx, client, dev, o, d.ReplacesCertID)
	if err != nil {
		return Result{Reason: d.Reason}, stageError{stageOrder, err}
	}
	// Record what was issued before touching the device, so a failed
	// install isn't answered with another certificate on the next run.
	if err := st.saveIssued(out.cert.CertPEM); err != nil {
		return Result{Reason: d.Reason}, fmt.Errorf("legoflow: couldn't record the new certificate in %s: %w", st.dir, err)
	}
	// Stopped after the order: the certificate is recorded as issued, but
	// nothing is sent to the device.
	if err := ctx.Err(); err != nil {
		return stoppedBeforeInstall(d, err)
	}
	// Save intent before calling the device: the process can stop just
	// after acceptance, before its first verification attempt.
	if o.Verify {
		if err := st.savePendingVerification(out.cert.CertPEM); err != nil {
			return Result{Reason: d.Reason}, fmt.Errorf("legoflow: couldn't record pending verification, so the issued certificate was not sent to the device: %w", err)
		}
	}
	restorePriorPending := func(err error) error {
		if o.Verify && len(prior.data) != 0 {
			if stateErr := st.savePendingVerification(prior.data); stateErr != nil {
				return errors.Join(err, fmt.Errorf("couldn't restore earlier pending verification: %w", stateErr))
			}
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		if o.Verify && len(prior.data) == 0 {
			// No install was attempted and there was no earlier intent.
			// Don't leave the newly issued leaf marked as pending.
			if stateErr := os.Remove(st.path("pending-verification", ".pem")); stateErr != nil && !errors.Is(stateErr, os.ErrNotExist) {
				err = errors.Join(err, errors.New("couldn't clear unattempted pending verification"))
			}
		} else {
			err = restorePriorPending(err)
		}
		return stoppedBeforeInstall(d, err)
	}
	if err := install(ctx, dev, out); err != nil {
		if cerr := ctx.Err(); cerr != nil && !errors.Is(err, cerr) && !deviceAnswered(err) {
			// The run ended while the device worked, and the error holds no
			// answer from the device: whatever the provider made of the
			// cancel, the outcome is open. A refusal that did arrive (an HTTP
			// status, a command's exit status) stays definite.
			err = fmt.Errorf("%w (the run was stopped meanwhile: %w)", err, cerr)
		}
		var detail error
		if errors.Is(err, certpush.ErrInstallCleanupIncomplete) && !errors.Is(err, certpush.ErrOutcomeUnknown) {
			detail = fmt.Errorf("legoflow: a new certificate was issued; %w", devmsg.CleanupIncomplete("installation", err))
		} else {
			detail = fmt.Errorf("legoflow: a new certificate was issued, but installing it failed: %w", err)
		}
		failure := error(stageError{stageDevice, detail})
		if installFailed(failure) {
			// A definite refusal cannot resolve earlier verification.
			failure = restorePriorPending(failure)
		}
		return Result{Reason: d.Reason}, failure
	}
	res := Result{Renewed: true, Reason: d.Reason, Certificate: out.cert}
	if o.Verify {
		timeout := o.VerifyTimeout
		if timeout == 0 {
			timeout = 3 * time.Minute
		}
		vctx, cancel := context.WithTimeout(ctx, timeout)
		err := verify(vctx, dev.Address(), o.Domains[0], out.cert.CertPEM)
		cancel()
		if err != nil {
			note, rerr := resetStale(ctx, dev, o.Domains[0], out.cert.CertPEM, timeout, err)
			if note != "" {
				res.Notes = append(res.Notes, note)
			}
			if rerr != nil {
				return res, fmt.Errorf("legoflow: installed, but the device doesn't serve it: %w", rerr)
			}
		}
	}

	if err := st.saveInstalled(out.cert.CertPEM); err != nil {
		return res, fmt.Errorf("legoflow: installed, but couldn't record it in %s: %w", st.dir, err)
	}
	st.clearPendingVerification()
	return res, nil
}

func stoppedBeforeInstall(d Decision, err error) (Result, error) {
	return Result{Reason: d.Reason}, fmt.Errorf("legoflow: a new certificate was issued, but the run was stopped before it was installed: %w", err)
}

// staleResetWait is the least time a device gets to serve the new
// certificate after a reset: BMCs take minutes to come back.
var staleResetWait = 10 * time.Minute

// resetStale handles a device that still serves another certificate after
// the install: when it is a certpush.StaleResetter, it is reset once and
// checked again. verr is the first verification's error, returned as it is
// when nothing else can be done.
func resetStale(ctx context.Context, dev certpush.Device, name string, certPEM []byte, timeout time.Duration, verr error) (string, error) {
	r, ok := dev.(certpush.StaleResetter)
	if !ok {
		return "", verr
	}
	want, err := certpush.LeafFromPEM(certPEM)
	if err != nil {
		return "", verr
	}
	// Reset only a device that answers with another certificate: one that
	// doesn't answer may be restarting already.
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	served, err := servedChain(sctx, dev.Address(), name)
	cancel()
	if err != nil || len(served) == 0 || bytes.Equal(served[0].Raw, want.Raw) {
		return "", verr
	}
	if err := r.ResetForNewCertificate(ctx); err != nil {
		if errors.Is(err, certpush.ErrNotSupported) {
			return "", verr
		}
		return "", fmt.Errorf("%w; resetting the device to load it failed: %v", verr, err)
	}
	note := fmt.Sprintf("%s kept serving its old certificate after the install, so it was reset to load the new one", dev.Address())
	wait := timeout
	if wait < staleResetWait {
		wait = staleResetWait
	}
	vctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if err := verify(vctx, dev.Address(), name, certPEM); err != nil {
		return note, fmt.Errorf("still not served after a reset: %w", err)
	}
	return note, nil
}

var errReconciliationBudget = errors.New("verification timeout is too short for reconciliation")

// confirmReconciledLeaf only checks the pinned leaf; it never resets the device.
func confirmReconciledLeaf(ctx context.Context, dev certpush.Device, o Options, certPEM []byte) error {
	if stopped := ctx.Err(); stopped != nil {
		return fmt.Errorf("legoflow: verification stopped before recording the installed certificate: %w", stopped)
	}
	timeout := o.VerifyTimeout
	if timeout == 0 {
		timeout = 3 * time.Minute
	}
	if timeout <= certpush.VerificationSettleWindow {
		return fmt.Errorf("legoflow: %w: verification timeout %s cannot accommodate reconciliation; set --verify-timeout (VerifyTimeout in the Go API) above %s", errReconciliationBudget, timeout, certpush.VerificationSettleWindow)
	}
	// Verify may accept a short streak at a deadline during an ordinary
	// install check. Reconciliation requires a full settled streak, so
	// expire this check by cancellation instead. A parent deadline might
	// still cut it short; check the parent before accepting success.
	vctx, cancel := context.WithCancelCause(ctx)
	timer := time.AfterFunc(timeout, func() { cancel(context.DeadlineExceeded) })
	defer timer.Stop()
	defer cancel(nil)
	err := verify(vctx, dev.Address(), o.Domains[0], certPEM)
	if stopped := ctx.Err(); stopped != nil {
		return fmt.Errorf("legoflow: verification stopped before recording the installed certificate: %w", stopped)
	}
	if err != nil || vctx.Err() != nil {
		return fmt.Errorf("legoflow: %w: the observed certificate did not stay stable; no install was recorded or ordered", ErrNotServed)
	}
	return nil
}

// verify is a variable so tests don't wait for a real handshake.
var verify = certpush.Verify

type obtained struct {
	cert certpush.Certificate
	csr  bool
}

// obtain gets a certificate for the device: signed from its own CSR for
// CSR devices, with a new key otherwise. Nothing is installed yet.
func obtain(ctx context.Context, client acmeClient, dev certpush.Device, o Options, replaces string) (obtained, error) {
	switch d := dev.(type) {
	case certpush.CSRDevice:
		req := o.CSR
		req.CommonName = o.Domains[0]
		req.AlternativeNames = o.Domains
		csrPEM, err := d.GenerateCSR(ctx, req)
		if err != nil {
			return obtained{}, err
		}
		csr, err := parseCSR(csrPEM)
		if err != nil {
			return obtained{}, err
		}
		// The CA signs only the names in the CSR. A device that drops some
		// would get a certificate that misses them, and every later run would
		// order again for the missing names.
		if missing := csrMissing(csr, o.Domains); len(missing) > 0 {
			return obtained{}, fmt.Errorf("legoflow: the device's CSR leaves out %s (it names only %s); some BMCs, OpenBMC among them, ignore alternative names, so request only the names the device puts in its CSR",
				strings.Join(missing, ", "), strings.Join(csrNames(csr), ", "))
		}
		res, err := withoutReplacesOnRefusal(ctx, replaces, func(r string) (*certificate.Resource, error) {
			return client.ObtainForCSR(certificate.ObtainForCSRRequest{CSR: csr, Bundle: true, ReplacesCertID: r})
		})
		if err != nil {
			return obtained{}, fmt.Errorf("legoflow: obtain: %w", err)
		}
		return obtained{cert: certpush.Certificate{CertPEM: res.Certificate}, csr: true}, nil
	case certpush.Uploader:
		res, err := withoutReplacesOnRefusal(ctx, replaces, func(r string) (*certificate.Resource, error) {
			if pc, ok := dev.(certpush.PreOrderChecker); ok && replaces != "" && r == "" {
				// The first order was refused. Recovery state could have
				// changed while it was in flight; recheck before reordering.
				if err := checkBeforeOrder(ctx, pc, o.Domains); err != nil {
					return nil, fmt.Errorf("device pre-order check failed; not ordered again: %w", err)
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			return client.Obtain(certificate.ObtainRequest{Domains: o.Domains, Bundle: true, ReplacesCertID: r})
		})
		if err != nil {
			return obtained{}, fmt.Errorf("legoflow: obtain: %w", err)
		}
		return obtained{cert: certpush.Certificate{CertPEM: res.Certificate, KeyPEM: res.PrivateKey}}, nil
	default:
		return obtained{}, fmt.Errorf("legoflow: device %s supports neither upload nor CSR", dev.Name())
	}
}

func install(ctx context.Context, dev certpush.Device, out obtained) error {
	if out.csr {
		return dev.(certpush.CSRDevice).ImportSigned(ctx, out.cert)
	}
	return dev.(certpush.Uploader).Install(ctx, out.cert)
}

// withoutReplacesOnRefusal runs an order with the ARI "replaces" field and,
// only if the CA refuses that field, once more without it. lego already
// handles the "alreadyReplaced" answer; this covers a CA that rejects the
// link in another way, for example when the old certificate came from
// another account. Any other failure (a DNS challenge, a rate limit) is
// returned as it is, so it isn't repeated at once.
//
// A stopped run places neither order: lego's order call takes no context, so
// ctx is checked before each.
func withoutReplacesOnRefusal(ctx context.Context, replaces string, order func(string) (*certificate.Resource, error)) (*certificate.Resource, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", errNotOrdered, err)
	}
	res, err := order(replaces)
	if err == nil || replaces == "" || !refusesReplaces(err) {
		return res, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w (not ordered again without the ARI replaces field: %w)", err, ctx.Err())
	}
	res, err2 := order("")
	if err2 != nil {
		// Both errors stay inspectable, so a rate limit on the second
		// order sets the wait before the next try.
		return nil, fmt.Errorf("%w (and again without the ARI replaces field: %w)", err, err2)
	}
	return res, nil
}

func refusesReplaces(err error) bool {
	var pd *acme.ProblemDetails
	if !errors.As(err, &pd) || !isProblem(err, "malformed", "conflict", "unauthorized") {
		return false
	}
	return strings.Contains(strings.ToLower(pd.Detail), "replace")
}

// nextTry returns when a failed run may try again: 1, 10 and 100 minutes
// after the first three failures, then a day, as Let's Encrypt's
// integration guide suggests, or later if the CA asked for that.
func nextTry(now time.Time, failures int, err error) time.Time {
	waits := []time.Duration{time.Minute, 10 * time.Minute, 100 * time.Minute}
	wait := 24 * time.Hour
	if failures >= 1 && failures <= len(waits) {
		wait = waits[failures-1]
	}
	next := now.Add(wait)
	var rl *acme.RateLimitedError
	if errors.As(err, &rl) {
		retry := now.Add(time.Hour)
		value := strings.TrimSpace(rl.RetryAfter)
		if t, err := http.ParseTime(value); err == nil && t.After(now) {
			// An HTTP-date is already a deadline. Do not convert it
			// using an independent real-clock sample.
			retry = t
		} else if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds > 0 {
			const maxSeconds = (1<<63 - 1) / int64(time.Second)
			retry = now.Add(time.Duration(min(seconds, maxSeconds)) * time.Second)
		}
		if retry.After(next) {
			next = retry
		}
	} else if pd := (*acme.ProblemDetails)(nil); errors.As(err, &pd) && pd.HTTPStatus == http.StatusTooManyRequests && now.Add(time.Hour).After(next) {
		next = now.Add(time.Hour)
	}
	return next
}

// csrNames lists the DNS names a CSR asks for: its common name and its
// subjectAltName DNS names (RFC 8555 section 7.4 allows either).
func csrNames(csr *x509.CertificateRequest) []string {
	var names []string
	for _, n := range append([]string{csr.Subject.CommonName}, csr.DNSNames...) {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// csrMissing lists the domains a CSR doesn't ask for.
func csrMissing(csr *x509.CertificateRequest, domains []string) []string {
	have := csrNames(csr)
	var missing []string
	for _, d := range domains {
		if !slices.Contains(have, strings.ToLower(strings.TrimSuffix(d, "."))) {
			missing = append(missing, d)
		}
	}
	return missing
}

func parseCSR(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("legoflow: device returned a CSR that is not PEM")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// timeNow is a variable so tests can move the clock.
var timeNow = time.Now

// waitOnceAfterCheck runs lego's propagation check as usual and, the first
// time it passes for a record, sleeps wait before saying the record is
// ready. Polls that fail don't wait, and a record only waits once.
//
// A cancel of ctx stops lego's poller: lego's wait.For tries again after an
// error unless the check also says stop, so a cancel returns stop with it,
// both before a probe and during the wait.
func waitOnceAfterCheck(ctx context.Context, wait time.Duration, sleep func(time.Duration) error) dns01.WrapPreCheckFunc {
	var mu sync.Mutex
	waited := map[string]bool{}
	return func(_, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
		if err := ctx.Err(); err != nil {
			return true, err
		}
		ok, err := check(fqdn, value)
		if !ok || err != nil {
			return ok, err
		}
		mu.Lock()
		first := !waited[fqdn+" "+value]
		waited[fqdn+" "+value] = true
		mu.Unlock()
		if first {
			// A cancel (the first Ctrl-C) ends the wait, and the check fails
			// with it, so lego stops instead of asking the CA to validate.
			if err := sleep(wait); err != nil {
				return true, err
			}
		}
		return true, nil
	}
}

// sleepCtx waits d, or less when ctx ends first, and then returns its error.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
