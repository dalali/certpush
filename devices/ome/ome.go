// Package ome replaces a Dell OpenManage Enterprise web certificate using a
// CSR whose private key stays in the appliance. It implements the leaf-only
// UploadCertificate action documented in the OME 3.10 RESTful API Guide.
package ome

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
)

const (
	generatePath = "/api/ApplicationService/Actions/ApplicationService.GenerateCSR"
	uploadPath   = "/api/ApplicationService/Actions/ApplicationService.UploadCertificate"
	maxPEM       = 64 << 10
	// steady is how long the web server has to answer before a CSR request.
	steady = 8 * time.Second
)

var errUploadInterrupted = errors.New("ome: upload response interrupted; installation outcome unknown")

// csrUnknown is a CSR request that went out without a CSR coming back. The
// appliance may hold a new pending key, so nobody may repeat the request or
// upload a certificate for an older CSR without a look at it first.
type csrUnknown struct {
	what  string // certpush's own words
	cause error
}

func (e *csrUnknown) Error() string {
	return "ome: generate CSR: " + e.what + "; the appliance may hold a new pending key, its certificate is unchanged; check the appliance's pending CSR before running certpush again"
}
func (e *csrUnknown) SafeError() string { return e.Error() }
func (e *csrUnknown) Unwrap() []error {
	if e.cause == nil {
		return []error{certpush.ErrOutcomeUnknown}
	}
	return []error{certpush.ErrOutcomeUnknown, e.cause}
}

var errLeafOnlyOptIn = errors.New("ome: this API uploads only the leaf; set CERTPUSH_OME_ALLOW_LEAF_ONLY only if clients already have the issuer chain")

// Config holds one appliance's management origin and credentials for a user
// with APPLIANCE_SETUP. CAFile optionally adds a private CA or the appliance's
// existing self-signed certificate to the system trust store.
type Config struct {
	BaseURL, Username, Password, CAFile, Email string
	// Organization, OrgUnit, City, State and Country fill the CSR fields that
	// the request itself leaves empty. OME's CSR takes all of them, and an
	// automatic run knows only the names.
	Organization, OrgUnit, City, State, Country string
	// AllowLeafOnly is required for CSR generation and permits a valid input
	// bundle to be reduced to its leaf.
	// Enable only when clients can already build the chain without OME
	// serving the supplied intermediates.
	AllowLeafOnly bool
}

var EnvVars = []string{
	"CERTPUSH_OME_URL", "CERTPUSH_OME_USERNAME", "CERTPUSH_OME_PASSWORD",
	"CERTPUSH_OME_CA_FILE (optional)", "CERTPUSH_OME_EMAIL (optional CSR subject email)",
	"CERTPUSH_OME_ORGANIZATION, CERTPUSH_OME_ORG_UNIT, CERTPUSH_OME_CITY, CERTPUSH_OME_STATE, CERTPUSH_OME_COUNTRY (CSR subject; every automatic run needs all five)",
	"CERTPUSH_OME_ALLOW_LEAF_ONLY (required for CSR generation; clients need the issuer chain separately)",
}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("ome", "OME")
	c := Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true),
		CAFile: r.Str("CA_FILE", false), Email: r.Str("EMAIL", false),
		Organization: r.Str("ORGANIZATION", false), OrgUnit: r.Str("ORG_UNIT", false), City: r.Str("CITY", false),
		State: r.Str("STATE", false), Country: r.Str("COUNTRY", false), AllowLeafOnly: r.Bool("ALLOW_LEAF_ONLY", false)}
	return c, r.Err()
}

type Device struct {
	base, addr, username, password, email string
	client                                *http.Client
	settle                                time.Duration
	allowLeafOnly                         bool
	subject                               certpush.CSRRequest
	mu                                    sync.Mutex
	// The same object can check a just-generated CSR before import. Separate
	// CLI invocations rely on OME to enforce the same-appliance matching key.
	pending       *x509.CertificateRequest
	needsValidCSR bool
}

var _ certpush.CSRDevice = (*Device)(nil)

func New(c Config) (*Device, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.ForceQuery ||
		u.RawQuery != "" || strings.Contains(c.BaseURL, "#") {
		return nil, errors.New("ome: a bare HTTPS appliance origin without credentials is required")
	}
	if c.Username == "" || strings.Contains(c.Username, ":") || c.Password == "" {
		return nil, errors.New("ome: username and password are required")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, errors.New("ome: invalid HTTPS port")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		ca, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, errors.New("ome: cannot read CA file")
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, errors.New("ome: cannot load system trust store")
		}
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("ome: CA file contains no valid certificates")
		}
		tlsConfig.RootCAs = pool
	}
	h := &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsConfig}, Timeout: 45 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Device{base: "https://" + u.Host, addr: net.JoinHostPort(u.Hostname(), port), username: c.Username,
		password: c.Password, email: c.Email, client: h, settle: time.Minute, allowLeafOnly: c.AllowLeafOnly,
		subject: certpush.CSRRequest{Organization: c.Organization, OrgUnit: c.OrgUnit, City: c.City, State: c.State, Country: c.Country}}, nil
}

func (d *Device) Name() string    { return "ome" }
func (d *Device) Address() string { return d.addr }

// Dell's OME 3.10 REST guide documents Basic authentication over verified TLS:
// https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/authentication?guid=guid-12bfee52-90ef-4ef0-b37c-f7071363fb11&lang=en-us
func (d *Device) post(ctx context.Context, path, contentType, op string, body []byte) ([]byte, error) {
	for until := time.Now().Add(d.settle); ; {
		if path == generatePath {
			d.waitSteady(ctx, until)
		}
		data, unreached, err := d.postOnce(ctx, path, contentType, op, body)
		// Only a request that never got a connection goes out once more. After
		// that the appliance may have made a new key: a second request could
		// finish before the first, and the appliance then keeps the key of a
		// CSR nobody has.
		if path != generatePath || !unreached || !time.Now().Before(until) {
			return data, err
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(err, ctx.Err())
		case <-time.After(min(d.settle/12, 5*time.Second)):
		}
	}
}

// waitSteady waits until the web server has answered with one certificate and
// without a gap for some seconds, but not past until. A new certificate
// restarts it, so a run right after another one can meet it just before it
// goes away, and lose its request.
func (d *Device) waitSteady(ctx context.Context, until time.Time) {
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	host, _, _ := net.SplitHostPort(d.addr)
	hold := min(steady, d.settle/6)
	var since time.Time
	var last *x509.Certificate
	for {
		c, err := certpush.Served(ctx, d.addr, host)
		if err != nil {
			since = time.Time{}
		} else if since.IsZero() || !c.Equal(last) {
			since, last = time.Now(), c
		}
		if !since.IsZero() && time.Since(since) >= hold {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(hold / 6):
		}
	}
}

// postOnce sends one request. unreached says that it can't have arrived: the
// appliance refused the connection or closed it before it was ready.
func (d *Device) postOnce(ctx context.Context, path, contentType, op string, body []byte) (data []byte, unreached bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, false, fmt.Errorf("ome: cannot create %s request", op)
	}
	var connected, sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				sent.Store(true)
			}
		},
	}))
	req.SetBasicAuth(d.username, d.password)
	req.Header.Set("Content-Type", contentType)
	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			if path == uploadPath && sent.Load() {
				return nil, false, errUploadInterrupted
			}
			if path == generatePath && connected.Load() {
				return nil, false, &csrUnknown{devmsg.Safe(ctx.Err()), ctx.Err()}
			}
			return nil, false, ctx.Err()
		}
		dropped := httpx.ConnectionDropped(err)
		unreached = !connected.Load() && (dropped || errors.Is(err, syscall.ECONNREFUSED))
		var timeout net.Error
		if path == uploadPath {
			cause := devmsg.Upload("ome: upload certificate", err)
			if dropped || (sent.Load() && errors.As(err, &timeout) && timeout.Timeout()) {
				return nil, unreached, fmt.Errorf("%w (%w)", errUploadInterrupted, cause)
			}
			return nil, unreached, cause
		}
		if connected.Load() {
			return nil, false, &csrUnknown{devmsg.Safe(err), err}
		}
		return nil, unreached, fmt.Errorf("ome: %s request failed (check HTTPS connectivity and trust)", op)
	}
	defer resp.Body.Close()
	// Status 200 is the documented acknowledgment. Dell's general response
	// codes also allow 204, a success without a body. Either one means that the
	// upload was accepted; that the certificate is served is for the caller's
	// verification to show.
	if resp.StatusCode != http.StatusOK && !(path == uploadPath && resp.StatusCode == http.StatusNoContent) {
		// A refusal (4xx) or a redirect made no key. A server error or a
		// success without a CSR doesn't say.
		if path == generatePath && (resp.StatusCode >= 500 || resp.StatusCode < 300) {
			return nil, false, &csrUnknown{what: fmt.Sprintf("HTTP %d", resp.StatusCode)}
		}
		return nil, false, fmt.Errorf("ome: %s returned HTTP %d", op, resp.StatusCode)
	}
	if path == uploadPath {
		return nil, false, nil
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxPEM+1))
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil || len(data) > maxPEM {
		return nil, false, &csrUnknown{"the answer could not be read", err}
	}
	return data, false, nil
}

type csrArgs struct {
	DistinguishedName string
	DepartmentName    string
	BusinessName      string
	Locality          string
	State             string
	Country           string
	Email             string
	KeySize           string
	San               string
}

func normalizedName(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

func requestedNames(r certpush.CSRRequest) ([]string, error) {
	names := r.AlternativeNames
	if len(names) == 0 {
		names = []string{r.CommonName}
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range names {
		if s == "" || strings.ContainsAny(s, ", \t\r\n\x00") || normalizedName(s) == "" {
			return nil, errors.New("ome: invalid requested SAN")
		}
		k := normalizedName(s)
		if !seen[k] {
			out = append(out, s)
			seen[k] = true
		}
	}
	if len(out) > 4 {
		return nil, errors.New("ome: OME supports at most four SANs")
	}
	return out, nil
}

func namesMatch(want []string, dns []string, ips []net.IP) bool {
	have := map[string]bool{}
	for _, s := range dns {
		// IP addresses are required to be encoded as iPAddress SANs.
		if net.ParseIP(s) != nil {
			return false
		}
		have[normalizedName(s)] = true
	}
	for _, ip := range ips {
		have[ip.String()] = true
	}
	if len(want) != len(have) {
		return false
	}
	for _, s := range want {
		if !have[normalizedName(s)] {
			return false
		}
	}
	return true
}

func subjectFieldMatches(want string, got []string) bool {
	return want == "" || (len(got) == 1 && got[0] == want)
}

func emailSANsMatch(want string, got []string) bool {
	return len(got) == 0 || (want != "" && len(got) == 1 && got[0] == want)
}

func decodeSingle(data []byte, typ string) *pem.Block {
	data = bytes.TrimSpace(data)
	b, rest := pem.Decode(data)
	if b == nil || b.Type != typ || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN "+typ+"-----")) ||
		bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil
	}
	return b
}

// fillSubject takes the subject fields the request leaves empty from the
// settings. Dell's request carries every one of them, so a missing one is
// named here, before the appliance is asked and drops its pending key.
func (d *Device) fillSubject(r *certpush.CSRRequest) error {
	var missing []string
	for _, f := range []struct {
		env        string
		have, from *string
	}{
		{"ORGANIZATION", &r.Organization, &d.subject.Organization},
		{"ORG_UNIT", &r.OrgUnit, &d.subject.OrgUnit},
		{"CITY", &r.City, &d.subject.City},
		{"STATE", &r.State, &d.subject.State},
		{"COUNTRY", &r.Country, &d.subject.Country},
	} {
		if *f.have = strings.TrimSpace(*f.have); *f.have == "" {
			*f.have = strings.TrimSpace(*f.from)
		}
		if *f.have == "" {
			missing = append(missing, "CERTPUSH_OME_"+f.env)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("ome: the CSR needs your organization's details; set %s", strings.Join(missing, ", "))
	}
	if c := r.Country; len(c) != 2 || strings.Trim(strings.ToUpper(c), "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return errors.New("ome: the country has to be its two-letter code, for example US; check CERTPUSH_OME_COUNTRY")
	}
	return nil
}

// csrPEM takes the PEM out of the answer. The API guide shows it bare; Dell's
// Ansible module documents the same action's answer as JSON with the PEM in
// CertificateData, and its sample has no line breaks:
// https://docs.ansible.com/projects/ansible/latest/collections/dellemc/openmanage/ome_application_certificate_module.html
func csrPEM(data []byte) []byte {
	const begin, end = "-----BEGIN CERTIFICATE REQUEST-----", "-----END CERTIFICATE REQUEST-----"
	var a struct{ CertificateData string }
	if json.Unmarshal(data, &a) != nil || a.CertificateData == "" {
		return data
	}
	text, ok := strings.CutPrefix(strings.TrimSpace(a.CertificateData), begin)
	if !ok {
		return nil
	}
	if text, ok = strings.CutSuffix(text, end); !ok {
		return nil
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// GenerateCSR calls Dell's OME 3.10 GenerateCSR action (JSON in, PEM out,
// bare or in JSON):
// https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/post-method-for-generatecsr?guid=guid-33a5e324-cdb3-4149-ab56-a184d5f72940&lang=en-us
func (d *Device) GenerateCSR(ctx context.Context, r certpush.CSRRequest) ([]byte, error) {
	if !d.allowLeafOnly {
		return nil, errLeafOnlyOptIn
	}
	if strings.TrimSpace(r.CommonName) == "" || strings.ContainsAny(r.CommonName, ", \t\r\n\x00") {
		return nil, errors.New("ome: a valid common name is required")
	}
	switch strings.ToUpper(r.KeyAlgorithm) {
	case "", "RSA", "TPM_ALG_RSA":
	default:
		return nil, errors.New("ome: only RSA CSR keys are supported")
	}
	size := r.KeyBitLength
	if size == 0 {
		size = 2048
	}
	if size != 2048 && size != 4096 {
		return nil, errors.New("ome: RSA key size must be 2048 or 4096")
	}
	names, err := requestedNames(r)
	if err != nil {
		return nil, err
	}
	if err := d.fillSubject(&r); err != nil {
		return nil, err
	}
	args := csrArgs{DistinguishedName: r.CommonName, DepartmentName: r.OrgUnit, BusinessName: r.Organization,
		Locality: r.City, State: r.State, Country: r.Country, Email: d.email, KeySize: strconv.Itoa(size), San: strings.Join(names, ",")}
	body, err := json.Marshal(args)
	if err != nil {
		return nil, errors.New("ome: cannot encode CSR request")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// A timed-out request may still replace the device's pending key. Never
	// continue to rely on an older locally remembered CSR after a new POST.
	d.pending = nil
	d.needsValidCSR = true
	data, err := d.post(ctx, generatePath, "application/json", "generate CSR", body)
	if err != nil {
		return nil, err
	}
	b := decodeSingle(csrPEM(data), "CERTIFICATE REQUEST")
	if b == nil {
		return nil, &csrUnknown{what: "invalid PEM CSR response"}
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, &csrUnknown{"invalid CSR signature or encoding", err}
	}
	key, ok := csr.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() != size || csr.Subject.CommonName != r.CommonName ||
		!subjectFieldMatches(r.OrgUnit, csr.Subject.OrganizationalUnit) ||
		!subjectFieldMatches(r.Organization, csr.Subject.Organization) ||
		!subjectFieldMatches(r.City, csr.Subject.Locality) ||
		!subjectFieldMatches(r.State, csr.Subject.Province) ||
		!subjectFieldMatches(r.Country, csr.Subject.Country) ||
		!namesMatch(names, csr.DNSNames, csr.IPAddresses) || !emailSANsMatch(d.email, csr.EmailAddresses) || len(csr.URIs) != 0 {
		return nil, errors.New("ome: CSR key, subject or SANs do not match the request")
	}
	d.pending = csr
	d.needsValidCSR = false
	return pem.EncodeToMemory(b), nil
}

// ImportSigned calls OME 3.10 UploadCertificate with a single signed PEM file:
// https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/post-method-for-uploadcertificate?guid=guid-04bd3344-ecc2-4d95-9884-386134aa82a7&lang=en-us
// Dell documents a separate chain option in the UI. No chain API request
// format is documented for this action. Accept a bundled input only when
// leaf-only upload was explicitly enabled; clients must already be able
// to build the chain. Validate supplied issuers before making any changes.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) != 0 {
		return errors.New("ome: appliance-generated keys are not uploaded")
	}
	bundle := cert.FullChain()
	if len(bundle) > maxPEM {
		return errors.New("ome: certificate bundle is too large")
	}
	leafPEM, chain := certpush.SplitLeaf(bundle)
	if len(bytes.TrimSpace(cert.CertPEM)) == 0 {
		return errors.New("ome: expected a leaf in CertPEM")
	}
	b := decodeSingle(leafPEM, "CERTIFICATE")
	if b == nil {
		return errors.New("ome: expected exactly one PEM leaf certificate")
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil || leaf.IsCA {
		return errors.New("ome: invalid leaf certificate")
	}
	key, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok || (key.N.BitLen() != 2048 && key.N.BitLen() != 4096) {
		return errors.New("ome: leaf must contain a 2048-bit or 4096-bit RSA key")
	}
	if err := checkIssuers(leaf, chain); err != nil {
		return err
	}
	if len(chain) != 0 && !d.allowLeafOnly {
		return errLeafOnlyOptIn
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.needsValidCSR {
		return errors.New("ome: generate a valid CSR before retrying import")
	}
	if d.pending != nil {
		names := append([]string(nil), d.pending.DNSNames...)
		for _, ip := range d.pending.IPAddresses {
			names = append(names, ip.String())
		}
		if !bytes.Equal(d.pending.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) ||
			!namesMatch(names, leaf.DNSNames, leaf.IPAddresses) || !emailSANsMatch(d.email, leaf.EmailAddresses) || len(leaf.URIs) != 0 {
			return errors.New("ome: leaf key or SANs do not match the appliance CSR")
		}
	}
	upload := pem.EncodeToMemory(b)
	_, err = d.post(ctx, uploadPath, "application/octet-stream", "upload certificate", upload)
	if errors.Is(err, errUploadInterrupted) {
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		// Dell notes that changing the web certificate restarts the web
		// service. Check a fresh TLS connection without resending the upload.
		// https://www.dell.com/support/kbdoc/en-us/000219280/openmanage-enterprise-3-10-x-to-4-0-migration
		base, parseErr := url.Parse(d.base)
		if parseErr != nil {
			return err
		}
		err = served.Within(ctx, d.settle, base, upload, err)
		if err != nil && ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
	}
	if err != nil {
		return err
	}
	d.pending = nil
	return nil
}

// checkIssuers validates the order and links of supplied issuers, not client
// trust. A bundle need not carry its root. OME receives none of these CAs.
func checkIssuers(child *x509.Certificate, chain []byte) error {
	seen := map[string]bool{string(child.Raw): true}
	for len(chain) != 0 {
		first, rest := certpush.SplitLeaf(chain)
		b := decodeSingle(first, "CERTIFICATE")
		if b == nil {
			return errors.New("ome: malformed certificate chain")
		}
		parent, err := x509.ParseCertificate(b.Bytes)
		if err != nil || seen[string(parent.Raw)] ||
			!bytes.Equal(child.RawIssuer, parent.RawSubject) || child.CheckSignatureFrom(parent) != nil {
			return errors.New("ome: certificate chain is not in issuer order or does not match the leaf")
		}
		seen[string(parent.Raw)] = true
		child, chain = parent, rest
	}
	return nil
}
