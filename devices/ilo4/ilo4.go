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
	"encoding/pem"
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

// ribcl posts one RIBCL script and returns the raw reply. iLO 4 answers with
// one or more <RESPONSE STATUS="0x...." MESSAGE='...'/> blocks followed by
// any command output.
func (d *Device) ribcl(ctx context.Context, script string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+"/ribcl", strings.NewReader(script))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "text/xml")
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	resp, err := d.client.Do(req)
	if err != nil {
		return "", devmsg.Wrap("ilo4: POST /ribcl", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", devmsg.Own(fmt.Sprintf("ilo4: POST /ribcl: HTTP %d redirect not followed, so the login isn't sent elsewhere; set %s to the address the iLO 4 answers on", resp.StatusCode, EnvURL))
	}
	if resp.StatusCode >= 300 {
		return "", devmsg.Said(fmt.Sprintf("ilo4: POST /ribcl: HTTP %d", resp.StatusCode), d.redact(string(data)))
	}
	return string(data), nil
}

var responseRe = regexp.MustCompile(`(?s)<RESPONSE\s+STATUS="([^"]+)"\s+MESSAGE='([^']*)'`)

// refusal is a failed RIBCL reply as an error. The status is kept when it
// is a RIBCL status number; the message is the device's words.
func refusal(what, status, message string) error {
	switch {
	case status == "":
		return devmsg.Said("no RIBCL response found", message)
	case statusRe.MatchString(status):
		return devmsg.Said("iLO 4 refused "+what+" (status "+status+")", message)
	}
	return devmsg.Said("iLO 4 refused "+what, message)
}

var statusRe = regexp.MustCompile(`^0x[0-9A-Fa-f]{1,8}$`)

// ribclWorst returns the first failing status and message of a reply, or ok
// when every response block succeeded.
func ribclWorst(reply string) (status, message string, ok bool) {
	found := false
	for _, m := range responseRe.FindAllStringSubmatch(reply, -1) {
		found = true
		if m[1] != "0x0000" {
			return m[1], m[2], false
		}
	}
	if !found {
		s := strings.TrimSpace(reply)
		if len(s) > 300 {
			s = s[:300]
		}
		return "", s, false
	}
	return "", "", true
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
	deadline := time.Now().Add(d.cfg.CSRWait)
	for {
		reply, err := d.ribcl(ctx, script)
		if err != nil {
			return nil, err
		}
		status, message, ok := ribclWorst(reply)
		switch {
		case ok:
			if csr := extractCSR(reply); csr != nil && strings.EqualFold(csrName(csr), r.CommonName) {
				return csr, nil
			}
			// No matching CSR yet: either iLO 4 is still generating or the
			// reply holds the CSR of an earlier request. Ask again.
		case status == "0x0088":
			// Still generating; keep asking.
		default:
			return nil, fmt.Errorf("ilo4: %w", refusal("the CSR request", status, d.redact(message)))
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("ilo4: iLO 4 produced no new CSR within %s", d.cfg.CSRWait)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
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
		return devmsg.Upload("ilo4: import", err)
	}
	if status, message, ok := ribclWorst(reply); !ok {
		return devmsg.Upload("ilo4: import", refusal("the certificate", status, d.redact(message)))
	}
	return nil
}

// redact removes the password, as sent and as XML-escaped, from text that
// came back from the device before it goes into an error.
func (d *Device) redact(s string) string {
	if d.cfg.Password == "" {
		return s
	}
	for _, p := range []string{d.cfg.Password, strings.Trim(xmlAttr(d.cfg.Password), `"`)} {
		s = strings.ReplaceAll(s, p, "[redacted]")
	}
	return s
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

var csrRe = regexp.MustCompile(`(?s)-----BEGIN CERTIFICATE REQUEST-----.*?-----END CERTIFICATE REQUEST-----`)

// extractCSR pulls the PEM-encoded CSR out of a RIBCL reply, if present.
func extractCSR(reply string) []byte {
	if m := csrRe.FindString(reply); m != "" {
		return []byte(m)
	}
	return nil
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
