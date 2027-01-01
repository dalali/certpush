// Package ilo4 installs the HTTPS certificate of an HPE iLO 4 BMC (the BMCs
// of Gen8 and Gen9 ProLiant servers) through the RIBCL XML interface.
//
// iLO 4 predates Redfish certificate support: it has no CertificateService
// and no HpeHttpsCert resource, and its only automation path is RIBCL over
// HTTPS. The HP iLO 4 Scripting and Command Line Guide documents the two
// commands used here: CERTIFICATE_SIGNING_REQUEST (the iLO 4 generates the
// key and CSR in the background; re-sending the script returns the CSR once
// it is ready) and IMPORT_CERTIFICATE (imports the signed certificate; the
// iLO 4 resets itself afterwards).
//
// iLO 4 keeps its own private key and IMPORT_CERTIFICATE only accepts a
// certificate whose key matches the CSR the iLO 4 generated, so every iLO 4
// needs its own certificate: unlike iLO 5 firmware 2.78+, there is no way to
// sideload a shared certificate and key. This provider therefore insists on
// an exact DNS name per device instead of a wildcard: with a wildcard every
// certificate would carry the same identifier set, which public CAs rate-limit
// to a few per week, while one exact name per iLO 4 stays well inside the
// per-registered-domain limits and makes each certificate match the name the
// device is reached by.
//
// The CSR iLO 4 generates carries a single DNS subject alternative name equal
// to the common name and no IP alternative name, so the device must be
// reached by that DNS name for a trusted connection; by IP address the name
// never matches.
package ilo4

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the connection settings for one iLO 4.
type Config struct {
	// BaseURL is the iLO 4 address, for example https://ilo01.example.com.
	BaseURL string
	// Username and Password are the iLO 4 login. The RIBCL endpoint accepts
	// HTTP basic authentication.
	Username string
	Password string
	// Insecure skips TLS verification of the iLO 4. Usually needed the first
	// time, while it still serves its factory self-signed certificate.
	Insecure bool
	// CSRWait is how long to wait for the iLO 4 to generate the CSR. HPE
	// documents up to 10 minutes; real iLO 4 units answer in one to two.
	CSRWait time.Duration
	// PollEvery is how often to ask the iLO 4 for the CSR while it is
	// generating it. Default 30 seconds.
	PollEvery  time.Duration
	HTTPClient *http.Client
}

// Env variable names.
const (
	EnvURL      = "CERTPUSH_ILO4_URL"
	EnvUsername = "CERTPUSH_ILO4_USERNAME"
	EnvPassword = "CERTPUSH_ILO4_PASSWORD"
	EnvInsecure = "CERTPUSH_ILO4_INSECURE"
)

// EnvVars lists the settings for device listings.
var EnvVars = []string{EnvURL, EnvUsername, EnvPassword, EnvInsecure + " (optional)"}

// ConfigFromEnv reads the CERTPUSH_ILO4_* variables.
func ConfigFromEnv() (Config, error) {
	c := Config{
		BaseURL:  os.Getenv(EnvURL),
		Username: os.Getenv(EnvUsername),
		Password: os.Getenv(EnvPassword),
	}
	if v := os.Getenv(EnvInsecure); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("ilo4: %s: %w", EnvInsecure, err)
		}
		c.Insecure = b
	}
	var missing []string
	for _, kv := range [][2]string{{EnvURL, c.BaseURL}, {EnvUsername, c.Username}, {EnvPassword, c.Password}} {
		if kv[1] == "" {
			missing = append(missing, kv[0])
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("ilo4: missing settings: %s", strings.Join(missing, ", "))
	}
	return c, nil
}

// Device is an HPE iLO 4 BMC.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.CSRDevice = (*Device)(nil)

// New returns an iLO 4 device.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("ilo4: invalid URL %s", httpx.ShowURL(cfg.BaseURL))
	}
	// The login goes in the RIBCL body and the Authorization header, so it
	// must never travel unencrypted. Insecure only skips certificate checks.
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("ilo4: URL %s must use https", httpx.ShowURL(cfg.BaseURL))
	}
	if cfg.CSRWait == 0 {
		cfg.CSRWait = 10 * time.Minute
	}
	if cfg.PollEvery == 0 {
		cfg.PollEvery = 30 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.Insecure}, //nolint:gosec // factory self-signed certificate
				// iLO's web server closes idle keep-alive connections and the
				// next request sent over one of them fails with EOF; opening a
				// fresh connection per request avoids that. iLO answers in
				// under a second, so the extra handshakes cost nothing.
				DisableKeepAlives: true,
			},
		}
	}
	// The login travels in the POST body, which Go's client would send again
	// on a 307 or 308 redirect, so redirects are never followed: a redirect
	// comes back as an error instead. The caller's client is copied, not
	// changed.
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Device{cfg: cfg, base: u, client: &c}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "ilo4" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.base.Port() != "" {
		return d.base.Host
	}
	return net.JoinHostPort(d.base.Hostname(), "443")
}

// ribcl sends one mutation script. Only a complete HTTP 200 response is
// evidence that can be interpreted as a RIBCL receipt.
func (d *Device) ribcl(ctx context.Context, script string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+"/ribcl", strings.NewReader(script))
	if err != nil {
		return "", devmsg.Own("ilo4: cannot construct RIBCL request")
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "text/xml")
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return "", devmsg.OutcomeUnknown("ilo4: POST /ribcl", errors.Join(ctx.Err(), err))
	}
	defer resp.Body.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if len(data) > limit || (resp.ContentLength > 0 && int64(len(data)) != resp.ContentLength) {
		err = errors.Join(err, errors.New("incomplete or oversized RIBCL response"))
	}
	if resp.StatusCode != http.StatusOK {
		cause := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode >= 500 || resp.StatusCode < 300 ||
			resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests {
			return "", devmsg.OutcomeUnknown("ilo4: POST /ribcl", errors.Join(ctx.Err(), cause, err))
		}
		// A complete affirmative or pending RIBCL status contradicts a
		// redirect/refusal HTTP status. Do not report a known refusal
		// when the device's own receipt indicates possible mutation.
		if err == nil {
			if receipt, parseErr := parseReceipt(string(data)); parseErr == nil {
				for _, code := range receipt.statuses {
					if code == "0x0000" || code == "0x0088" {
						return "", devmsg.OutcomeUnknown("ilo4: contradictory HTTP and RIBCL response", cause)
					}
				}
			}
		}
		if resp.StatusCode < 400 {
			return "", devmsg.OutcomeUnknown("ilo4: POST /ribcl", errors.Join(ctx.Err(), cause, err))
		}
		return "", devmsg.Upload("ilo4: POST /ribcl", cause)
	}
	if err != nil {
		return "", devmsg.OutcomeUnknown("ilo4: RIBCL response not complete", errors.Join(ctx.Err(), err))
	}
	return string(data), nil
}

// redirectHint preserves fixed diagnostic guidance through the sealed
// outcome error, without displaying a device-provided redirect target.
func redirectHint(err error) string {
	var status *httpx.StatusError
	if errors.As(err, &status) && status.Code >= 300 && status.Code < 400 {
		return "; redirect not followed, so the login isn't sent elsewhere; set " + EnvURL + " to the address the iLO 4 answers on"
	}
	return ""
}

var statusRe = regexp.MustCompile(`^0x[0-9A-Fa-f]{1,8}$`)

type ribclReceipt struct {
	statuses []string
	csr      []byte
}

// parseReceipt accepts the RIBCL wrapper and the complete response/output
// fragments that may follow it, not a matching substring from a truncated
// or unrelated document. The response status attributes are unique, and
// any CSR must be a single complete output, never an arbitrary XML echo.
func parseReceipt(reply string) (ribclReceipt, error) {
	invalid := errors.New("no complete RIBCL response found")
	dec := xml.NewDecoder(strings.NewReader(reply))
	var out ribclReceipt
	var wrapper bool
	var raw strings.Builder
	var rawStarted, rawEnded bool
	for {
		token, err := dec.Token()
		if err == io.EOF {
			if wrapper || len(out.statuses) == 0 {
				return ribclReceipt{}, invalid
			}
			if data := strings.TrimSpace(raw.String()); data != "" {
				if len(out.csr) != 0 {
					return ribclReceipt{}, invalid
				}
				out.csr = []byte(data)
			}
			return out, nil
		}
		if err != nil {
			return ribclReceipt{}, invalid
		}
		switch t := token.(type) {
		case xml.StartElement:
			if rawStarted {
				rawEnded = true
			}
			if t.Name.Space != "" {
				return ribclReceipt{}, invalid
			}
			switch t.Name.Local {
			case "RIBCL":
				if wrapper {
					return ribclReceipt{}, invalid
				}
				wrapper = true
			case "RESPONSE":
				var code string
				seen := map[string]bool{}
				for _, a := range t.Attr {
					if a.Name.Local != "STATUS" && a.Name.Local != "MESSAGE" {
						continue
					}
					if a.Name.Space != "" || seen[a.Name.Local] {
						return ribclReceipt{}, invalid
					}
					seen[a.Name.Local] = true
					if a.Name.Local == "STATUS" {
						code = a.Value
					}
				}
				if !statusRe.MatchString(code) {
					return ribclReceipt{}, invalid
				}
				value, err := receiptText(dec)
				if err != nil || strings.TrimSpace(value) != "" {
					return ribclReceipt{}, invalid
				}
				n, err := strconv.ParseUint(code[2:], 16, 32)
				if err != nil {
					return ribclReceipt{}, invalid
				}
				out.statuses = append(out.statuses, fmt.Sprintf("0x%04x", n))
			case "CERTIFICATE_SIGNING_REQUEST":
				value, err := receiptText(dec)
				if err != nil || len(out.csr) != 0 || strings.TrimSpace(raw.String()) != "" {
					return ribclReceipt{}, invalid
				}
				out.csr = []byte(strings.TrimSpace(value))
				if len(out.csr) == 0 {
					return ribclReceipt{}, invalid
				}
			case "INFORM":
				if _, err := receiptText(dec); err != nil {
					return ribclReceipt{}, invalid
				}
			default:
				return ribclReceipt{}, invalid
			}
		case xml.EndElement:
			if rawStarted {
				rawEnded = true
			}
			if !wrapper || t.Name.Local != "RIBCL" || t.Name.Space != "" {
				return ribclReceipt{}, invalid
			}
			wrapper = false
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				if rawEnded {
					return ribclReceipt{}, invalid
				}
				rawStarted = true
			}
			raw.Write(t)
		case xml.Comment:
			if rawStarted {
				rawEnded = true
			}
		case xml.ProcInst:
			if rawStarted {
				rawEnded = true
			}
			if t.Target != "xml" || wrapper {
				return ribclReceipt{}, invalid
			}
		default:
			return ribclReceipt{}, invalid
		}
	}
}

func receiptText(dec *xml.Decoder) (string, error) {
	var b strings.Builder
	for {
		token, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := token.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		default:
			return "", errors.New("invalid nested RIBCL receipt")
		}
	}
}

// receiptDisposition preserves the documented pending status and explicit
// single-command refusal. A success plus failure can describe different
// commands in a script; that cannot establish that the mutation was refused.
func receiptDisposition(r ribclReceipt) (status string, pending, ok, uncertain bool) {
	var failures int
	for _, code := range r.statuses {
		if code == "0x0000" {
			continue
		}
		if status == "" {
			status = code
		}
		failures++
		if code == "0x0088" {
			pending = true
		}
		if code != status {
			uncertain = true
		}
	}
	if failures == 0 {
		return "", false, true, false
	}
	if pending {
		if status != "0x0088" || uncertain || len(r.csr) != 0 {
			return status, false, false, true
		}
		return status, true, false, false
	}
	if failures != len(r.statuses) || uncertain || len(r.csr) != 0 {
		return status, false, false, true
	}
	return status, false, false, false
}

func refusal(what, status string) error {
	return devmsg.Own(fmt.Sprintf("ilo4: iLO 4 refused %s (status %s)", what, status))
}

// GenerateCSR implements certpush.CSRDevice. The first request starts the
// generation; iLO 4 answers status 0x0088 while it works and returns the CSR
// once it is ready. Requests after the deadline fail.
func (d *Device) GenerateCSR(ctx context.Context, r certpush.CSRRequest) ([]byte, error) {
	if r.CommonName == "" {
		return nil, errors.New("ilo4: CSR needs a common name")
	}
	if strings.HasPrefix(r.CommonName, "*.") || r.CommonName == "*" {
		return nil, fmt.Errorf("ilo4: iLO 4 needs an exact DNS name, not the wildcard %q: every iLO 4 keeps its own key, so give each one its own name (for example ilo46.example.com) and the certificates stay unique", r.CommonName)
	}
	for _, n := range r.AlternativeNames {
		if n != "" && !strings.EqualFold(n, r.CommonName) {
			return nil, fmt.Errorf("ilo4: iLO 4's CSR carries no subject alternative names beyond the common name; %q does not match %q", n, r.CommonName)
		}
	}
	script := d.csrScript(r)
	wait, cancel := context.WithTimeout(ctx, d.cfg.CSRWait)
	defer cancel()
	pending := false
	unknown := func(err error) error {
		return devmsg.OutcomeUnknown("ilo4: no new CSR confirmed; inspect the pending CSR before retrying"+redirectHint(err), err)
	}
	for {
		if err := wait.Err(); err != nil {
			if pending {
				return nil, unknown(err)
			}
			return nil, err
		}
		reply, err := d.ribcl(wait, script)
		if err != nil {
			if pending || errors.Is(err, certpush.ErrOutcomeUnknown) {
				return nil, unknown(err)
			}
			return nil, err
		}
		receipt, err := parseReceipt(reply)
		if err != nil {
			return nil, unknown(err)
		}
		status, stillPending, ok, unclear := receiptDisposition(receipt)
		switch {
		case unclear:
			return nil, unknown(errors.New("contradictory RIBCL response"))
		case ok:
			if matchingCSR(receipt.csr, r) {
				return receipt.csr, nil
			}
			// A complete successful receipt can contain the earlier CSR
			// while the requested one is being generated. Poll the same
			// script only when that CSR is itself well-formed, signed and
			// names a different, unambiguous identifier. Never use it.
			oldName := csrName(receipt.csr)
			if oldName == "" || strings.ContainsAny(oldName, "* \t\r\n") || strings.EqualFold(oldName, r.CommonName) ||
				!matchingCSR(receipt.csr, certpush.CSRRequest{CommonName: oldName}) {
				return nil, unknown(errors.New("CSR subject, signature or identifiers did not match the request"))
			}
			pending = true
		case stillPending:
			pending = true // documented pending response
		default:
			if pending {
				return nil, unknown(refusal("the CSR request", status))
			}
			return nil, refusal("the CSR request", status)
		}
		select {
		case <-wait.Done():
			return nil, unknown(wait.Err())
		case <-time.After(d.cfg.PollEvery):
		}
	}
}

// ImportSigned implements certpush.CSRDevice. iLO 4 only accepts a
// certificate whose key matches the CSR it generated, so the leaf alone is
// sent, followed by RESET_RIB: the iLO 4 resets itself and serves the new
// certificate, which the caller's verification waits for.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.CertPEM) == 0 {
		return errors.New("ilo4: no certificate to import")
	}
	leaf, _ := certpush.SplitLeaf(cert.CertPEM)
	script := fmt.Sprintf(`<RIBCL VERSION="2.2">
<LOGIN USER_LOGIN=%s PASSWORD=%s>
<RIB_INFO MODE="write">
<IMPORT_CERTIFICATE>
%s
</IMPORT_CERTIFICATE>
<RESET_RIB/>
</RIB_INFO>
</LOGIN>
</RIBCL>
`, xmlAttr(d.cfg.Username), xmlAttr(d.cfg.Password), strings.TrimRight(string(leaf), "\n"))
	reply, err := d.ribcl(ctx, script)
	if err != nil {
		if errors.Is(err, certpush.ErrOutcomeUnknown) {
			return devmsg.OutcomeUnknown("ilo4: import outcome unconfirmed"+redirectHint(err), err)
		}
		return devmsg.Upload("ilo4: import", err)
	}
	receipt, err := parseReceipt(reply)
	if err != nil {
		return devmsg.OutcomeUnknown("ilo4: certificate import response unconfirmed", err)
	}
	status, pending, ok, unclear := receiptDisposition(receipt)
	if unclear || pending || len(receipt.csr) != 0 {
		return devmsg.OutcomeUnknown("ilo4: certificate import/reset outcome unconfirmed", nil)
	}
	if !ok {
		return refusal("the certificate", status)
	}
	return nil
}

// csrScript builds the RIBCL script that asks the iLO 4 for a CSR. Sending
// the same script again is how the iLO 4 is polled: it answers 0x0088 while
// generating and returns the CSR once it is ready.
func (d *Device) csrScript(r certpush.CSRRequest) string {
	var b strings.Builder
	b.WriteString("<RIBCL VERSION=\"2.2\">\n")
	fmt.Fprintf(&b, "<LOGIN USER_LOGIN=%s PASSWORD=%s>\n", xmlAttr(d.cfg.Username), xmlAttr(d.cfg.Password))
	b.WriteString("<RIB_INFO MODE=\"write\">\n<CERTIFICATE_SIGNING_REQUEST>\n")
	csrField(&b, "CSR_COUNTRY", r.Country)
	csrField(&b, "CSR_STATE", r.State)
	csrField(&b, "CSR_LOCALITY", r.City)
	csrField(&b, "CSR_ORGANIZATION", r.Organization)
	csrField(&b, "CSR_ORGANIZATIONAL_UNIT", r.OrgUnit)
	csrField(&b, "CSR_COMMON_NAME", r.CommonName)
	b.WriteString("</CERTIFICATE_SIGNING_REQUEST>\n</RIB_INFO>\n</LOGIN>\n</RIBCL>\n")
	return b.String()
}

func csrField(b *strings.Builder, name, value string) {
	if value == "" {
		return
	}
	fmt.Fprintf(b, "<%s VALUE=%s/>\n", name, xmlAttr(value))
}

// xmlAttr quotes a value as an XML attribute, escaping what XML needs.
func xmlAttr(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return `"` + r.Replace(s) + `"`
}

// Validate the actual returned CSR, not merely a matching CN in a
// substring. No unsupported generation retry follows a mismatched receipt.
func matchingCSR(data []byte, r certpush.CSRRequest) bool {
	if !strings.HasPrefix(strings.TrimSpace(string(data)), "-----BEGIN CERTIFICATE REQUEST-----") ||
		strings.Count(string(data), "-----BEGIN ") != 1 || strings.Count(string(data), "-----END ") != 1 {
		return false
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return false
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil || !strings.EqualFold(csr.Subject.CommonName, r.CommonName) ||
		len(csr.IPAddresses) != 0 || len(csr.URIs) != 0 || len(csr.EmailAddresses) != 0 || len(csr.DNSNames) > 1 {
		return false
	}
	commonNames := 0
	for _, name := range csr.Subject.Names {
		if name.Type.String() == "2.5.4.3" {
			commonNames++
		}
	}
	if commonNames != 1 {
		return false
	}
	if r.Country != "" && (len(csr.Subject.Country) != 1 || !strings.EqualFold(r.Country, csr.Subject.Country[0])) {
		return false
	}
	for _, name := range csr.DNSNames {
		if !strings.EqualFold(name, r.CommonName) {
			return false
		}
	}
	// x509 exposes the usual SANs but may ignore other GeneralName
	// variants. If a SAN extension is present, prove it contains only
	// the one documented DNS identifier, not hidden additional names.
	sanCount := 0
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		sanCount++
		if sanCount != 1 {
			return false
		}
		var seq, name asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &seq)
		if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound || len(seq.Bytes) == 0 {
			return false
		}
		rest, err = asn1.Unmarshal(seq.Bytes, &name)
		if err != nil || len(rest) != 0 || name.Class != asn1.ClassContextSpecific || name.Tag != 2 || name.IsCompound || !strings.EqualFold(string(name.Bytes), r.CommonName) {
			return false
		}
	}
	for _, f := range []struct {
		want string
		got  []string
	}{
		{r.State, csr.Subject.Province},
		{r.City, csr.Subject.Locality}, {r.Organization, csr.Subject.Organization}, {r.OrgUnit, csr.Subject.OrganizationalUnit},
	} {
		if f.want != "" && (len(f.got) != 1 || f.got[0] != f.want) {
			return false
		}
	}
	return true
}

// csrName returns the common name of a PEM-encoded CSR, or "".
func csrName(csrPEM []byte) string {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return ""
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return ""
	}
	return csr.Subject.CommonName
}
