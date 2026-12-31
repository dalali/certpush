package legoflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/homedir"
	"github.com/dalali/certpush/internal/httpx"
	"golang.org/x/crypto/ssh"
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
// left (half, for certificates of 10 days or less), as Let's Encrypt
// recommends.
//
// extraOK skips the check for names nobody asked for. It is set for CSR
// devices, which may add their own host name to the CSR; renewing for that
// name would never stop.
func decide(now time.Time, current *x509.Certificate, domains []string, ari renewalInfoFunc, extraOK bool) Decision {
	if current == nil {
		return Decision{Renew: true, Reason: "no current certificate"}
	}
	for _, d := range domains {
		if err := current.VerifyHostname(d); err != nil {
			return Decision{Renew: true, Reason: fmt.Sprintf("current certificate doesn't cover %s", d)}
		}
	}
	if extra := extraNames(current, domains); len(extra) > 0 && !extraOK {
		return Decision{Renew: true, Reason: fmt.Sprintf("current certificate also names %s, which is no longer requested", strings.Join(extra, ", "))}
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

// extraNames lists DNS names on c that aren't among domains.
func extraNames(c *x509.Certificate, domains []string) []string {
	want := map[string]bool{}
	for _, d := range domains {
		want[strings.ToLower(strings.TrimSuffix(d, "."))] = true
	}
	var extra []string
	for _, n := range c.DNSNames {
		if !want[strings.ToLower(n)] {
			extra = append(extra, n)
		}
	}
	return extra
}

// current is what a renewal decision is based on.
type current struct {
	// cert is the certificate the device is taken to have, or nil.
	cert *x509.Certificate
	// why overrides the decision's reason when cert is nil.
	why string
	// issued is the last certificate issued for the device, installed or not.
	issued *x509.Certificate
	// servedOther is true when the device answered with a certificate other
	// than the last one issued for it.
	servedOther bool
	// installFailed preserves a definite failure for a leaf that was issued
	// but not recorded as installed, independent of what the probe sees.
	installFailed bool
	// probeUnavailable distinguishes the offline case from a matching leaf.
	probeUnavailable bool
	verifyPending    bool
	installDeferred  bool
	observedExpired  bool
	// reconcilePEM is an issued leaf now served by the device. Defer
	// recording it until the renewal decision is complete and still live.
	reconcilePEM []byte
	// expiredRecovery is only a scheduling hint, never the current certificate.
	expiredRecovery *x509.Certificate
}

// pickCurrent chooses which certificate counts as the device's current one:
// what the device serves, compared with what certpush last installed. A
// device that was reset or had its certificate replaced by hand shows up
// here, so it gets a new certificate instead of waiting for the old one to
// age out. A served certificate certpush didn't install counts only if a
// CA the system trusts issued it for the name: a factory, self-signed or
// private-CA certificate (Proxmox, VMCA) never makes a renewal "not due".
//
// notStaging is set for the default CA, Let's Encrypt production: then the
// certificate certpush installed last doesn't count when Let's Encrypt's
// staging environment issued it, so a staging certificate an older version
// kept under the default CA's names is replaced. Staging is told by its
// issuer's name, which starts with "(STAGING)", not by a failed trust
// check: a device that leaves the intermediate out, or a machine without the
// usual trust list, would otherwise order a certificate on every run.
func pickCurrent(stored *x509.Certificate, served []*x509.Certificate, servedErr error, domains []string, roots *x509.CertPool, now time.Time, notStaging bool) (*x509.Certificate, string) {
	if servedErr != nil || len(served) == 0 {
		// Can't see the device right now: go by what was installed last,
		// unless that is a staging certificate under the default CA, which
		// must not hold up a production one.
		if stored != nil && notStaging && issuedByStaging(stored) {
			return nil, "the last certificate installed is from Let's Encrypt's staging environment"
		}
		return stored, ""
	}
	leaf := served[0]
	if stored != nil && bytes.Equal(stored.Raw, leaf.Raw) {
		if notStaging && issuedByStaging(stored) {
			return nil, "the device serves a certificate from Let's Encrypt's staging environment"
		}
		return stored, ""
	}
	if len(domains) > 0 && publiclyTrusted(served, domains[0], roots, now) {
		return leaf, ""
	}
	if stored != nil {
		return nil, "the device serves a different certificate than the last one installed"
	}
	return nil, "the device serves a certificate no trusted CA issued for this name (a factory or self-signed one)"
}

// issuedByStaging reports whether c comes from Let's Encrypt's staging
// environment, whose intermediates are all named "(STAGING) ...".
func issuedByStaging(c *x509.Certificate) bool {
	if strings.HasPrefix(c.Issuer.CommonName, "(STAGING)") {
		return true
	}
	for _, o := range c.Issuer.Organization {
		if strings.HasPrefix(o, "(STAGING)") {
			return true
		}
	}
	return false
}

func publiclyTrusted(chain []*x509.Certificate, name string, roots *x509.CertPool, now time.Time) bool {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		DNSName:       name,
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err == nil
}

// state keeps what certpush knows about one device and name across runs:
// the last certificate installed, the last one issued (installed or not)
// and recent failures. Files are per device, so devices that share a name
// (an HA pair) don't overwrite each other.
type state struct {
	dir           string
	key           string
	historicalKey string // lossy key used by earlier versions
	// defaultCA is true for Let's Encrypt production.
	defaultCA bool
}

// newState keeps each device, first domain and CA's renewal history separate.
// The default and explicit Let's Encrypt production directories are equivalent.
func newState(dir string, dev certpush.Device, domains []string, caDirURL string) *state {
	name := strings.ToLower(strings.TrimSuffix(domains[0], "."))
	key := safeName(dev.Name() + "_" + dev.Address() + "_" + name)
	st := &state{dir: dir}
	caSuffix := ""
	if caDirURL == "" || caDirURL == lego.LEDirectoryProduction {
		st.defaultCA = true
		caDirURL = lego.LEDirectoryProduction
	} else {
		sum := sha256.Sum256([]byte(caDirURL))
		caSuffix = "_ca-" + hex.EncodeToString(sum[:6])
	}
	st.historicalKey = key + caSuffix
	// Quoting each tuple field preserves its boundaries. Keep the exact
	// digest and on-disk format already used by bounded long identities.
	identity := fmt.Sprintf("%q/%q/%q/%q", dev.Name(), dev.Address(), name, caDirURL)
	digest := sha256.Sum256([]byte(identity))
	const maxKey = 255 - len(".json")
	if len(st.historicalKey) > maxKey {
		st.key = key[:48] + "~" + hex.EncodeToString(digest[:]) + caSuffix
	} else {
		st.key = "~" + hex.EncodeToString(digest[:])
	}
	return st
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return strings.TrimLeft(b.String(), ".")
}

func (s *state) path(kind, ext string) string {
	return filepath.Join(s.dir, kind, s.key+ext)
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// A temporary file with a name of its own (mode 0600), so two runs
	// writing the same state file don't write into one temporary file.
	f, err := newStateTemp(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (s *state) saveInstalled(certPEM []byte) error {
	return writeFile(s.path("certs", ".pem"), certPEM)
}

var (
	errInstalledState = errors.New("installed certificate state is unreadable or invalid; check the saved installed certificate and its permissions")
	errIssuedState    = errors.New("issued certificate state is unreadable or invalid; check the saved issued certificate and its permissions")
)

func (s *state) readStateLeaf(kind string, stateErr error) (*x509.Certificate, []byte, error) {
	const maxStatePEM = 1 << 20
	path := s.path(kind, ".pem")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxStatePEM {
		return nil, nil, stateErr
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, stateErr
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxStatePEM+1))
	if err != nil || len(data) > maxStatePEM {
		return nil, nil, stateErr
	}
	leaf := parseStateBundle(data)
	if leaf == nil {
		return nil, nil, stateErr
	}
	return leaf, data, nil
}

func (s *state) saveIssued(certPEM []byte) error {
	return writeFile(s.path("issued", ".pem"), certPEM)
}

// A missing marker means there is nothing to verify. An existing but
// unreadable marker cannot safely be interpreted as a completed install.
var errPendingVerificationState = errors.New("pending verification state is unreadable or invalid; check the pending-verification state file and its permissions before retrying; no certificate was ordered")

type pendingVerification struct {
	leaf *x509.Certificate
	data []byte
}

// loadPendingVerification runs under the device lock. Do not follow
// symlinks or open non-regular files, which may block instead of reading.
func (s *state) loadPendingVerification() (pendingVerification, error) {
	path := s.path("pending-verification", ".pem")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return pendingVerification{}, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return pendingVerification{}, errPendingVerificationState
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return pendingVerification{}, errPendingVerificationState
	}
	leaf := parseStateBundle(data)
	if leaf == nil {
		return pendingVerification{}, errPendingVerificationState
	}
	return pendingVerification{leaf: leaf, data: data}, nil
}

// parseStateBundle reads all certificates structurally, without changing
// trust, chain order, or which leaf the saved state identifies.
func parseStateBundle(data []byte) *x509.Certificate {
	remaining := bytes.TrimSpace(data)
	var leaf *x509.Certificate
	for len(remaining) != 0 {
		const begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
		if !bytes.HasPrefix(remaining, []byte(begin)) {
			return nil
		}
		body, tail, ok := bytes.Cut(remaining, []byte(end))
		if !ok || bytes.Contains(body[len(begin):], []byte("-----BEGIN ")) {
			return nil
		}
		block, rest := pem.Decode(remaining[:len(body)+len(end)])
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil
		}
		if leaf == nil {
			leaf = cert
		}
		remaining = bytes.TrimSpace(tail)
	}
	return leaf
}

func (s *state) savePendingVerification(certPEM []byte) error {
	return writeFile(s.path("pending-verification", ".pem"), certPEM)
}

func (s *state) clearPendingVerification() {
	_ = os.Remove(s.path("pending-verification", ".pem"))
}

type failures struct {
	Count     int       `json:"count"`
	Last      time.Time `json:"last"`
	NextTry   time.Time `json:"next_try"`
	LastError string    `json:"last_error"`
	// Summary is set by versions that keep only fixed words in LastError.
	// An older record's LastError may hold what a device or the CA sent,
	// so it isn't shown.
	Summary int `json:"summary,omitempty"`
	// InstallFailed is set when the last failure was the device saying,
	// for sure, that a step of the install failed (saving the
	// configuration, adding the chain, binding the certificate), as
	// opposed to an answer that was lost. A device that serves the new
	// certificate then doesn't make that install count as done.
	InstallFailed bool `json:"install_failed,omitempty"`
	// InstallLeaf binds a definite failure to the issued leaf it was for.
	InstallLeaf string `json:"install_leaf,omitempty"`
	// InstallDeferred protects the earlier refusal while a newly issued
	// replacement has no confirmed outcome.
	InstallDeferred bool `json:"install_deferred,omitempty"`
	// InstallError is that install's summary, in the same fixed words as
	// LastError. It stays with InstallFailed when a later order fails and
	// LastError then says what that order hit.
	InstallError string `json:"install_error,omitempty"`
}

var errFailureState = errors.New("renewal failure state is unreadable or invalid; check the failures state file and its permissions before retrying")

// readFailures distinguishes a genuinely absent file from unknown state.
func (s *state) readFailures() (*failures, error) {
	const maxFailureBytes = 64 << 10
	path := s.path("failures", ".json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFailureBytes {
		return nil, errFailureState
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errFailureState
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFailureBytes+1))
	if err != nil || len(data) > maxFailureBytes {
		return nil, errFailureState
	}
	var f failures
	if json.Unmarshal(data, &f) != nil || f.Count <= 0 || f.Last.IsZero() || !f.NextTry.After(f.Last) {
		return nil, errFailureState
	}
	if f.Summary != summaryVersion {
		f.LastError = "an earlier failure (its details aren't kept)"
		f.InstallError = ""
	}
	return &f, nil
}

// bindLegacyInstallFailure associates a pre-fingerprint refusal with the
// previously issued leaf before a new order can replace that record.
func (s *state) bindLegacyInstallFailure() error {
	f, readErr := s.readFailures()
	if readErr != nil {
		return readErr
	}
	if f == nil || !f.InstallFailed || f.InstallLeaf != "" {
		return nil
	}
	issued, _, err := s.readStateLeaf("issued", errIssuedState)
	if err != nil {
		return err
	}
	if issued != nil {
		f.InstallLeaf = leafFingerprint(issued)
	} else {
		// Keep the refusal on record, but there is no recoverable leaf
		// to associate with it. It cannot belong to a future order.
		f.InstallLeaf = "unknown"
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(s.path("failures", ".json"), data)
}

// deferInstall is armed before ordering, so saving a returned certificate
// cannot erase a prior refusal even if the process stops before submission.
func (s *state) deferInstall() error {
	f, readErr := s.readFailures()
	if readErr != nil {
		return readErr
	}
	if f == nil || !f.InstallFailed || f.InstallDeferred {
		return nil
	}
	f.InstallDeferred = true
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(s.path("failures", ".json"), data)
}

func (s *state) recordFailure(now time.Time, err error) error {
	f, readErr := s.readFailures()
	if readErr != nil {
		return readErr
	}
	if f == nil {
		f = &failures{}
	}
	f.Count++
	f.Last = now
	f.NextTry = nextTry(now, f.Count, err)
	// Only a summary in fixed words is kept on disk: the full text can hold
	// what a device, the CA or a DNS provider sent back.
	f.LastError = failureSummary(err)
	f.Summary = summaryVersion
	// The definite outcome of an install belongs to the certificate it
	// installed: only a run that went on to the device (with a new
	// certificate) replaces it. A later order that fails leaves it as it was.
	var se stageError
	if errors.As(err, &se) && se.stage == stageDevice && (!f.InstallDeferred || installFailed(err)) {
		// An ambiguous submission cannot erase a prior refusal while
		// nothing confirms the new leaf. A definite refusal gets its own
		// identity instead.
		f.InstallFailed = installFailed(err)
		f.InstallDeferred = false
		f.InstallLeaf = ""
		f.InstallError = ""
		if f.InstallFailed {
			issued, _, readErr := s.readStateLeaf("issued", errIssuedState)
			if readErr != nil {
				return readErr
			}
			if issued != nil {
				f.InstallLeaf = leafFingerprint(issued)
			}
			f.InstallError = f.LastError
		}
	}
	if len(f.LastError) > 300 {
		f.LastError = f.LastError[:300] + "..."
	}
	data, _ := json.MarshalIndent(f, "", "  ")
	return writeFile(s.path("failures", ".json"), data)
}

// installFailed tells whether err is a failed install whose outcome isn't
// open: the device answered, and the answer was a failure. A cancel, a
// timeout or dropped connection remains ambiguous unless a provider
// positively establishes a definitive refusal. Explicit unknown and
// acknowledged publication with incomplete cleanup are never refusals.
func installFailed(err error) bool {
	var se stageError
	if !errors.As(err, &se) || se.stage != stageDevice {
		return false
	}
	var ne net.Error
	var exitMissing *ssh.ExitMissingError
	var refusal interface{ DeviceRefused() }
	switch {
	case errors.Is(err, certpush.ErrOutcomeUnknown), errors.Is(err, certpush.ErrInstallCleanupIncomplete):
		return false
	case errors.As(err, &refusal):
		return true
	case gatewayAnswer(err),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		httpx.ConnectionDropped(err), errors.As(err, &exitMissing),
		errors.As(err, &ne) && ne.Timeout():
		return false
	}
	return true
}

// Stages of a run, for the failure record.
const (
	stageOrder  = "getting the certificate"
	stageDevice = "the device"
)

// stageError marks which stage of a run an error comes from.
type stageError struct {
	stage string
	err   error
}

func (e stageError) Error() string { return e.err.Error() }
func (e stageError) Unwrap() error { return e.err }

// failureSummary says where a failure happened in fixed words: the CA's
// standard error type and HTTP status, the DNS step, or the device's typed
// summary. The full error was printed by the run that failed.
func failureSummary(err error) string {
	var se stageError
	if !errors.As(err, &se) {
		return devmsg.Safe(err)
	}
	if se.stage == stageDevice {
		return "the device: " + devmsg.Safe(se.err)
	}
	var rl *acme.RateLimitedError
	var pd *acme.ProblemDetails
	switch {
	case errors.As(err, &rl) && rl.ProblemDetails != nil:
		pd = rl.ProblemDetails
	case errors.As(err, &pd):
	}
	if pd != nil {
		kind := strings.TrimPrefix(pd.Type, "urn:ietf:params:acme:error:")
		if !acmeErrorTypes[kind] || kind == pd.Type {
			kind = "an error"
		}
		return fmt.Sprintf("the certificate authority: %s (HTTP %d)", kind, pd.HTTPStatus)
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "dns01") || strings.Contains(low, "dns-01") || strings.Contains(low, "propagation") || strings.Contains(low, "presenting token") {
		return "the DNS step (DNS-01 challenge)"
	}
	return stageOrder + ": " + devmsg.Safe(se.err)
}

// summaryVersion marks a failure record whose LastError holds fixed words.
const summaryVersion = 1

// acmeErrorTypes are the error types RFC 8555 (section 6.7) names, with
// alreadyReplaced from RFC 9773. Only these are kept by name: the CA
// chooses the type it sends.
var acmeErrorTypes = map[string]bool{
	"accountDoesNotExist": true, "alreadyRevoked": true, "badCSR": true,
	"badNonce": true, "badPublicKey": true, "badRevocationReason": true,
	"badSignatureAlgorithm": true, "caa": true, "compound": true,
	"connection": true, "dns": true, "externalAccountRequired": true,
	"incorrectResponse": true, "invalidContact": true, "malformed": true,
	"orderNotReady": true, "rateLimited": true, "rejectedIdentifier": true,
	"serverInternal": true, "tls": true, "unauthorized": true,
	"unsupportedContact": true, "unsupportedIdentifier": true,
	"userActionRequired": true, "alreadyReplaced": true,
}

// newStateTemp reserves a private, unique name without repeating the target
// basename (which may already be as long as the filesystem permits).
func newStateTemp(dir string) (*os.File, error) {
	return os.CreateTemp(dir, ".state-tmp-*")
}

// checkWritable checks the actual destinations and probes each directory
// with the same temporary-name scheme used by writeFile. It never replaces
// existing state, and concurrent runs have independent probes.
func (s *state) checkWritable() error {
	for _, target := range []string{s.path("issued", ".pem"), s.path("certs", ".pem"), s.path("failures", ".json")} {
		if err := checkStateTarget(target); err != nil {
			return err
		}
	}
	return nil
}

func checkStateTarget(target string) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(target)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("state path %s is not a regular file", target)
	}
	f, err := newStateTemp(dir)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(make([]byte, 4096)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func leafFingerprint(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(sum[:])
}

func failedInstallFor(f *failures, issued *x509.Certificate) bool {
	return f != nil && f.InstallFailed && issued != nil &&
		(f.InstallLeaf == "" || f.InstallLeaf == leafFingerprint(issued))
}

func (s *state) clearFailures() {
	_ = os.Remove(s.path("failures", ".json"))
}

// servedChain and trustRoots are variables so tests can stand in for the
// device and the system trust store.
var (
	servedChain = certpush.ServedChain
	trustRoots  *x509.CertPool
)

// currentCertificate looks at what the device serves and what was issued
// and installed last, and returns what a renewal decision should be based on.
func currentCertificate(ctx context.Context, dev certpush.Device, st *state, domains []string, marker pendingVerification, f *failures, installed, issued *x509.Certificate, issuedPEM []byte) (current, error) {
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	served, err := servedChain(sctx, dev.Address(), domains[0])
	// A probe's own timeout can use stored state. A canceled parent must
	// stop before reconciling any observations into that state.
	if canceled := ctx.Err(); canceled != nil {
		return current{}, canceled
	}
	persistedInstalled := installed
	// Pending verification describes a device operation, not the most
	// recent order. The latter might never have reached the device.
	pending, pendingPEM := marker.leaf, marker.data
	available := err == nil && len(served) > 0
	// Evaluate this using persisted installed state, not the result of
	// reconciliation: failed cleanup can leave a stale older marker.
	latestAlreadyConfirmed := issued != nil && installed != nil &&
		installed.Equal(issued) && !failedInstallFor(f, issued)
	observed, observedPEM := issued, issuedPEM
	if available && !latestAlreadyConfirmed && pending != nil && pending.Equal(served[0]) {
		observed, observedPEM = pending, pendingPEM
	}
	var reconcilePEM []byte
	if available && observed != nil && observed.Equal(served[0]) &&
		(installed == nil || !installed.Equal(observed)) && !(st.defaultCA && issuedByStaging(observed)) &&
		!failedInstallFor(f, observed) {
		// Only the exact observed leaf can be recorded as installed. Keep
		// issuance history even when the observed leaf predates it.
		reconcilePEM = observedPEM
		installed = observed
	}

	cert, why := pickCurrent(installed, served, err, domains, trustRoots, timeNow(), st.defaultCA)
	cur := current{cert: cert, why: why, issued: issued, reconcilePEM: reconcilePEM, probeUnavailable: err != nil || len(served) == 0}
	// A definite install failure stays with the certificate it was for, also
	// when the device serves it with a trusted chain: serving it doesn't
	// show that the configuration was saved or every binding made.
	cur.installFailed = failedInstallFor(f, issued) &&
		(installed == nil || !bytes.Equal(installed.Raw, issued.Raw))
	latestConfirmed := issued != nil && installed != nil &&
		installed.Equal(issued) && !failedInstallFor(f, issued)
	cur.verifyPending = pending != nil && !(st.defaultCA && issuedByStaging(pending)) &&
		(installed == nil || !installed.Equal(pending)) && !latestConfirmed
	cur.observedExpired = !cur.probeUnavailable && !timeNow().Before(served[0].NotAfter)
	if cur.observedExpired && cur.issued != nil && !issuedByStaging(cur.issued) &&
		!bytes.Equal(cur.issued.Raw, served[0].Raw) &&
		recentlyExpiredForRecovery(served, domains, trustRoots, timeNow()) {
		cur.expiredRecovery = served[0]
	}
	if cur.issued != nil {
		if err == nil && len(served) > 0 {
			cur.servedOther = !bytes.Equal(cur.issued.Raw, served[0].Raw)
		} else if persistedInstalled == nil || !bytes.Equal(persistedInstalled.Raw, cur.issued.Raw) {
			// Can't see the device, and the last install didn't finish.
			cur.servedOther = true
		}
	}
	cur.installDeferred = f != nil && f.InstallFailed && f.InstallDeferred &&
		issued != nil && !failedInstallFor(f, issued) && cur.servedOther
	return cur, nil
}

// Historical validation is only used to recognize a recently expired leaf
// for recovery scheduling. It must never replace current-time validation.
func recentlyExpiredForRecovery(chain []*x509.Certificate, domains []string, roots *x509.CertPool, now time.Time) bool {
	leaf := chain[0]
	age := now.Sub(leaf.NotAfter)
	if age <= 0 || age > 24*time.Hour || issuedByStaging(leaf) || len(domains) == 0 {
		return false
	}
	at := leaf.NotAfter.Add(-time.Nanosecond)
	for _, domain := range domains {
		if !publiclyTrusted(chain, domain, roots, at) {
			return false
		}
	}
	return true
}

// claimExpiredRecovery allows only one attempted supplemental order for a
// given state identity and expired leaf, even if the CA backdates issuance.
func (s *state) expiryRecoveryPath(leaf *x509.Certificate) string {
	return s.expiryRecoveryPathFor(s.key, leaf)
}

func (s *state) expiryRecoveryPathFor(identity string, leaf *x509.Certificate) string {
	key := sha256.New()
	key.Write([]byte(identity))
	key.Write([]byte{0})
	key.Write(leaf.Raw)
	return filepath.Join(s.dir, "expiry-recovery", hex.EncodeToString(key.Sum(nil)))
}

// Read only: a failed CSR or other pre-order step must not consume recovery.
// An existing claim for the historical identity and exact same leaf still
// blocks recovery, but new claims are scoped to the collision-resistant key.
func (s *state) expiryRecoveryAvailable(leaf *x509.Certificate) bool {
	_, err := os.Lstat(s.expiryRecoveryPath(leaf))
	return errors.Is(err, os.ErrNotExist) && s.legacyExpiryRecoveryAvailable(leaf)
}

func (s *state) legacyExpiryRecoveryAvailable(leaf *x509.Certificate) bool {
	if s.historicalKey == "" || s.historicalKey == s.key {
		return true
	}
	_, err := os.Lstat(s.expiryRecoveryPathFor(s.historicalKey, leaf))
	return errors.Is(err, os.ErrNotExist)
}

func (s *state) claimExpiredRecovery(ctx context.Context, leaf *x509.Certificate) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", errNotOrdered, err)
	}
	if !s.legacyExpiryRecoveryAvailable(leaf) {
		return errExpiryRecoveryUnavailable
	}
	name := s.expiryRecoveryPath(leaf)
	if os.MkdirAll(filepath.Dir(name), 0o700) != nil {
		return errExpiryRecoveryUnavailable
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errExpiryRecoveryUnavailable
	}
	if f.Close() != nil {
		return errExpiryRecoveryUnavailable
	}
	if err := ctx.Err(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("%w: %w", errNotOrdered, err)
	}
	return nil
}

func stateDir(o Options) (string, error) {
	if o.StateDir != "" {
		return o.StateDir, nil
	}
	home, err := homedir.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".certpush"), nil
}
