// Package paloalto imports a certificate and key into a Palo Alto Networks
// firewall or Panorama through the PAN-OS XML API, optionally points an
// SSL/TLS service profile at it, and commits.
//
// The certificate keeps the same name on every run, so anything that
// already uses it (the management interface's SSL/TLS service profile,
// GlobalProtect, a decryption profile) picks up the new one after the
// commit. PAN-OS only accepts an encrypted private key, so certpush encrypts
// the key with a random one-time passphrase before uploading it.
//
// A full commit also commits every other administrator's pending changes,
// and the XML API documents no way to see them first. So a commit is a
// partial commit of CommitAdmin's changes (the API key's admin user name,
// as in the XML API's commit documentation,
// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit),
// and a full commit happens only
// when FullCommit asks for it. With neither, the settings are refused
// before anything is changed.
package paloalto

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one firewall.
type Config struct {
	// BaseURL is the management address, for example https://fw01.example.com.
	BaseURL string
	// APIKey is generated with type=keygen for an admin with XML API rights.
	APIKey string
	// CertName is the certificate's name in PAN-OS. Default "certpush".
	CertName string
	// TLSProfile, when set, is the SSL/TLS service profile to point at it.
	TLSProfile string
	// Commit commits the configuration afterwards. ConfigFromEnv defaults it
	// to true; callers of New must set it, since false leaves the change
	// uncommitted.
	Commit bool
	// CommitAdmin makes the commit a partial commit of only this
	// administrator's changes: the API key's admin user name. Commit needs
	// it, or FullCommit.
	CommitAdmin string
	// FullCommit allows a full commit, which also commits other
	// administrators' pending changes. Use it only where nobody else
	// changes the firewall's configuration.
	FullCommit bool
	// CommitTimeout bounds the wait for the commit job. Default 10 minutes.
	CommitTimeout time.Duration
	Insecure      bool
	HTTPClient    *http.Client
	pollEvery     time.Duration
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_PALOALTO_URL", "CERTPUSH_PALOALTO_API_KEY",
	"CERTPUSH_PALOALTO_CERT_NAME (optional, default certpush)", "CERTPUSH_PALOALTO_TLS_PROFILE (optional)",
	"CERTPUSH_PALOALTO_COMMIT (optional, default true)", "CERTPUSH_PALOALTO_COMMIT_ADMIN (the API key's admin user name: a partial commit of its changes; needed to commit unless FULL_COMMIT is true)",
	"CERTPUSH_PALOALTO_FULL_COMMIT (optional, default false: a full commit, which also commits other admins' pending changes; not with COMMIT_ADMIN)",
	"CERTPUSH_PALOALTO_COMMIT_TIMEOUT (optional, default 10m)", "CERTPUSH_PALOALTO_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_PALOALTO_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("paloalto", "PALOALTO")
	c := Config{
		BaseURL:       r.Str("URL", true),
		APIKey:        r.Str("API_KEY", true),
		CertName:      r.Default("CERT_NAME", "certpush"),
		TLSProfile:    r.Str("TLS_PROFILE", false),
		Commit:        r.Bool("COMMIT", true),
		CommitAdmin:   r.Str("COMMIT_ADMIN", false),
		FullCommit:    r.Bool("FULL_COMMIT", false),
		CommitTimeout: r.Duration("COMMIT_TIMEOUT", defaultCommitTimeout),
		Insecure:      r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

const defaultCommitTimeout = 10 * time.Minute

// Device is a PAN-OS firewall.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a PAN-OS device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("paloalto", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.CertName == "" {
		cfg.CertName = "certpush"
	}
	// Palo Alto's admin guide allows names up to 63 characters on a firewall
	// and 31 on Panorama. Refused here, before a certificate is ordered.
	// https://docs.paloaltonetworks.com/pan-os/11-0/pan-os-admin/certificate-management/obtain-certificates/import-a-certificate-and-private-key
	if len(cfg.CertName) > 63 {
		return nil, fmt.Errorf("paloalto: the certificate name is %d characters; PAN-OS takes at most 63 (31 on Panorama)", len(cfg.CertName))
	}
	if strings.ContainsAny(cfg.CertName+cfg.TLSProfile+cfg.CommitAdmin, "'\"<>&") {
		return nil, fmt.Errorf("paloalto: names can't contain quotes or <>&")
	}
	if cfg.FullCommit && cfg.CommitAdmin != "" {
		return nil, fmt.Errorf("paloalto: CERTPUSH_PALOALTO_FULL_COMMIT and CERTPUSH_PALOALTO_COMMIT_ADMIN contradict each other (a full commit, or a partial commit of one admin's changes); set only one")
	}
	if cfg.Commit && cfg.CommitAdmin == "" && !cfg.FullCommit {
		return nil, fmt.Errorf("paloalto: a commit needs the API key's admin user name (CERTPUSH_PALOALTO_COMMIT_ADMIN), so that only its changes are committed; " +
			"set CERTPUSH_PALOALTO_FULL_COMMIT=true to commit other admins' pending changes too, or CERTPUSH_PALOALTO_COMMIT=false to leave the change uncommitted")
	}
	if cfg.pollEvery == 0 {
		cfg.pollEvery = 5 * time.Second
	}
	if cfg.CommitTimeout <= 0 {
		cfg.CommitTimeout = defaultCommitTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	} else {
		// A caller's own client gets the same rule on redirects.
		client = httpx.SameHostRedirects(client)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "paloalto" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

// panScalar rejects nested or namespaced receipt fields instead of
// letting XML's scalar decoder silently flatten them into valid evidence.
type panScalar string

func (s *panScalar) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	invalid := errors.New("invalid PAN-OS scalar field")
	if start.Name.Space != "" || len(start.Attr) != 0 {
		return invalid
	}
	var text strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return invalid
		}
		switch t := tok.(type) {
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			*s = panScalar(text.String())
			return nil
		default:
			return invalid
		}
	}
}

type panJob struct {
	XMLName  xml.Name    `xml:"job"`
	Text     string      `xml:",chardata"`
	Inner    string      `xml:",innerxml"`
	IDs      []panScalar `xml:"id"`
	Types    []panScalar `xml:"type"`
	Statuses []panScalar `xml:"status"`
	Results  []panScalar `xml:"result"`
}

type panMessage struct {
	XMLName xml.Name `xml:"msg"`
	Text    string   `xml:",chardata"`
	Inner   string   `xml:",innerxml"`
	Lines   []string `xml:"line"`
}

type panResult struct {
	XMLName xml.Name    `xml:"result"`
	Jobs    []panJob    `xml:"job"`
	Models  []panScalar `xml:"model"`
	Text    string      `xml:",chardata"`
}

type response struct {
	Status string
	Code   string
	Msg    panMessage
	Result panResult
}

// decodeResponse admits exactly one complete response envelope. Restrict the
// fields that can decide whether a write or job succeeded; XML's default
// struct decoder otherwise silently accepts duplicate scalar fields.
func decodeResponse(data []byte) (response, error) {
	invalid := errors.New("invalid PAN-OS response envelope")
	dec := xml.NewDecoder(bytes.NewReader(data))
	var root xml.StartElement
	for {
		tok, err := dec.Token()
		if err != nil {
			return response{}, invalid
		}
		switch t := tok.(type) {
		case xml.StartElement:
			root = t
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return response{}, invalid
			}
		case xml.Comment, xml.ProcInst:
		default:
			return response{}, invalid
		}
		if root.Name.Local != "" {
			break
		}
	}
	if root.Name != (xml.Name{Local: "response"}) {
		return response{}, invalid
	}
	var r response
	seen := map[string]bool{}
	for _, a := range root.Attr {
		if a.Name.Local != "status" && a.Name.Local != "code" {
			continue
		}
		if a.Name.Space != "" || seen[a.Name.Local] {
			return response{}, invalid
		}
		seen[a.Name.Local] = true
		if a.Name.Local == "status" {
			r.Status = a.Value
		} else {
			r.Code = a.Value
		}
	}
	var wire struct {
		Messages []panMessage `xml:"msg"`
		Results  []panResult  `xml:"result"`
	}
	if err := dec.DecodeElement(&wire, &root); err != nil || len(wire.Messages) > 1 || len(wire.Results) > 1 {
		return response{}, invalid
	}
	if len(wire.Messages) == 1 {
		r.Msg = wire.Messages[0]
		if r.Msg.XMLName.Space != "" {
			return response{}, invalid
		}
	}
	if len(wire.Results) == 1 {
		r.Result = wire.Results[0]
		if r.Result.XMLName.Space != "" {
			return response{}, invalid
		}
		for _, j := range r.Result.Jobs {
			if j.XMLName.Space != "" {
				return response{}, invalid
			}
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return r, nil
		}
		if err != nil {
			return response{}, invalid
		}
		switch t := tok.(type) {
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return response{}, invalid
			}
		case xml.Comment:
		default:
			return response{}, invalid
		}
	}
}

// codeSuffix is " (code N)" for the documented error code, or "". Code 403
// is for a login or permission that failed, an invalid key included, so it
// says that too.
// https://docs.paloaltonetworks.com/ngfw/api/getting-started/pan-os-xml-api-error-codes
func (r response) codeSuffix() string {
	c := strings.TrimSpace(r.Code)
	if c == "" || len(c) > 8 || strings.Trim(c, "0123456789") != "" {
		return ""
	}
	if c == "403" {
		return " (code 403): the API key was refused, or its admin has too few rights"
	}
	return " (code " + c + ")"
}

func (r response) message() string {
	m := strings.TrimSpace(r.Msg.Text + " " + strings.Join(r.Msg.Lines, " "))
	if m == "" {
		m = strings.TrimSpace(r.Result.Text)
	}
	return m
}

// A mutation is not a read just because both use POST. A redirect must
// never replay an import, configuration change or commit, even on one host.
func (d *Device) do(ctx context.Context, q url.Values, file []byte) (response, error) {
	if err := ctx.Err(); err != nil {
		return response{}, err
	}
	mutation := q.Get("type") == "import" || q.Get("type") == "config" || q.Get("type") == "commit"
	unknown := func(cause error) error {
		if mutation {
			return devmsg.OutcomeUnknown("paloalto: "+q.Get("type"), cause)
		}
		return cause
	}
	var req *http.Request
	var err error
	endpoint := d.base.String() + "/api/"
	if file != nil {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		w, _ := mw.CreateFormFile("file", "certpush.pem")
		_, _ = w.Write(file)
		mw.Close()
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"?"+q.Encode(), &body)
		if err == nil {
			req.Header.Set("Content-Type", mw.FormDataContentType())
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(q.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return response{}, err
	}
	req.Header.Set("X-PAN-KEY", d.cfg.APIKey)
	client := d.client
	if mutation {
		noFollow := *client
		noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &noFollow
	}
	if err := ctx.Err(); err != nil {
		return response{}, err
	}
	resp, err := client.Do(req)
	// The import sends the key's one-time passphrase in the URL query.
	if err != nil {
		return response{}, unknown(redactErr(err, q.Get("passphrase")))
	}
	defer resp.Body.Close()
	const maxReply = 8 << 20
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if len(data) > maxReply {
		readErr = errors.New("PAN-OS response exceeds limit")
	}
	var r response
	var decodeErr error
	if readErr == nil {
		r, decodeErr = decodeResponse(data)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Preserve definite HTTP refusals, but a server failure does not
		// tell us whether a requested write took effect.
		statusErr := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode >= 500 || (readErr == nil && decodeErr == nil && (r.Status == "success" || r.Code == "19" || r.Code == "20")) {
			return r, unknown(statusErr)
		}
		if readErr == nil && decodeErr == nil && r.Status == "error" {
			return r, devmsg.WithSaid(statusErr, r.codeSuffix(), r.message())
		}
		return r, statusErr
	}
	if readErr != nil {
		return r, unknown(readErr)
	}
	if decodeErr != nil {
		return r, unknown(decodeErr)
	}
	// https://docs.paloaltonetworks.com/ngfw/api/getting-started/pan-os-xml-api-error-codes
	// A complete explicit API refusal is definite; contradictory receipts
	// and internal errors do not establish that nothing was changed.
	switch r.Status {
	case "success":
		if r.Code == "" || r.Code == "19" || r.Code == "20" {
			return r, nil
		}
	case "error":
		switch r.Code {
		case "", "1", "6", "7", "8", "10", "12", "13", "14", "15", "16", "17", "18", "400", "403":
			return r, devmsg.Said("PAN-OS reported failure"+r.codeSuffix(), r.message())
		}
	}
	return r, unknown(errors.New("unconfirmed PAN-OS response status"))
}

// profileRoot returns where SSL/TLS service profiles live: /config/shared
// on a firewall, /config/panorama on Panorama (whose /config/shared holds
// objects for device groups). Panorama reports model "Panorama" or "M-...".
// The version request supplies the platform model; do not guess on an
// absent, ambiguous or unsupported model before selecting a write target.
// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions
func (d *Device) profileRoot(ctx context.Context) (string, error) {
	r, err := d.do(ctx, url.Values{"type": {"version"}}, nil)
	if err != nil {
		return "", err
	}
	if len(r.Result.Models) != 1 {
		return "", errors.New("PAN-OS response did not identify one system model")
	}
	m := strings.TrimSpace(string(r.Result.Models[0]))
	if m == "Panorama" || (strings.HasPrefix(m, "M-") && len(m) > 2) {
		return "/config/panorama", nil
	}
	if strings.HasPrefix(m, "PA-") && len(m) > 3 {
		return "/config/shared", nil
	}
	return "", errors.New("PAN-OS response did not identify a supported system model")
}

// encryptKey re-encodes the key in its traditional form and encrypts it with
// AES-256-CBC, the legacy PEM encryption OpenSSL (and PAN-OS) can read.
func encryptKey(keyPEM []byte, pass string) ([]byte, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("no PEM key found")
	}
	var der []byte
	var typ string
	switch block.Type {
	case "RSA PRIVATE KEY", "EC PRIVATE KEY":
		der, typ = block.Bytes, block.Type
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		if rk := asRSA(k); rk != nil {
			der, typ = x509.MarshalPKCS1PrivateKey(rk), "RSA PRIVATE KEY"
		} else if ec := asEC(k); ec != nil {
			if der, err = x509.MarshalECPrivateKey(ec); err != nil {
				return nil, err
			}
			typ = "EC PRIVATE KEY"
		} else {
			return nil, fmt.Errorf("unsupported key type %T", k)
		}
	default:
		return nil, fmt.Errorf("unsupported PEM block %q", block.Type)
	}
	//lint:ignore SA1019 PAN-OS requires this existing legacy import format; do not use it for new protocols.
	enc, err := x509.EncryptPEMBlock(rand.Reader, typ, der, []byte(pass), x509.PEMCipherAES256)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(enc), nil
}

// webServerAway reports whether err looks like the management web server
// restarting: no connection, a connection cut off, or a gateway error from
// the front end. An answer from PAN-OS itself is never one.
func webServerAway(err error) bool {
	var se *httpx.StatusError
	if errors.As(err, &se) {
		return se.Code == http.StatusBadGateway || se.Code == http.StatusServiceUnavailable || se.Code == http.StatusGatewayTimeout
	}
	var op *net.OpError
	return errors.As(err, &op) || httpx.ConnectionDropped(err)
}

// passphraseLen is the length of the key's one-time passphrase, in hex digits
// (120 random bits). Palo Alto's pages on the import API name no limit, but its
// guide for a hardware security module wants fewer than 32 characters when a
// certificate with its key is imported there. certpush keeps to that here
// too, to be safe; whether the API refuses a longer one isn't documented.
// https://docs.paloaltonetworks.com/ngfw/administration/certificate-management/secure-keys-with-hardware-security-module/set-up-connectivity-with-hsm-pan-os/set-up-connectivity-with-thales-ciphertrust-manager-hsm
const passphraseLen = 30

// Install imports the certificate and encrypted key under CertName, sets the
// service profile if configured, and commits.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("paloalto: a private key is required")
	}
	b := make([]byte, passphraseLen/2)
	_, _ = rand.Read(b)
	pass := hex.EncodeToString(b)
	key, err := encryptKey(cert.KeyPEM, pass)
	if err != nil {
		return fmt.Errorf("paloalto: prepare key: %w", err)
	}
	bundle := append(append(append([]byte{}, cert.FullChain()...), '\n'), key...)
	q := url.Values{"type": {"import"}, "category": {"keypair"}, "certificate-name": {d.cfg.CertName}, "format": {"pem"}, "passphrase": {pass}}
	if _, err := d.do(ctx, q, bundle); err != nil {
		return devmsg.Upload("paloalto: import "+d.cfg.CertName, err)
	}
	if d.cfg.TLSProfile != "" {
		root, err := d.profileRoot(ctx)
		if err != nil {
			return devmsg.Upload("paloalto: read system model", err)
		}
		q := url.Values{"type": {"config"}, "action": {"set"},
			"xpath":   {fmt.Sprintf("%s/ssl-tls-service-profile/entry[@name='%s']", root, d.cfg.TLSProfile)},
			"element": {"<certificate>" + d.cfg.CertName + "</certificate>"}}
		if _, err := d.do(ctx, q, nil); err != nil {
			return devmsg.Upload("paloalto: set profile "+d.cfg.TLSProfile, err)
		}
	}
	if !d.cfg.Commit {
		return nil
	}
	cmd := "<commit></commit>" // FullCommit, checked in New
	if d.cfg.CommitAdmin != "" {
		cmd = "<commit><partial><admin><member>" + d.cfg.CommitAdmin + "</member></admin></partial></commit>"
	}
	r, err := d.do(ctx, url.Values{"type": {"commit"}, "cmd": {cmd}}, nil)
	if err != nil {
		return devmsg.Upload("paloalto: commit", err)
	}
	// A commit receipt either explicitly says nothing changed or supplies
	// a job to poll. A success envelope by itself proves neither.
	// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
	noChanges := len(r.Msg.Lines) == 0 && !strings.Contains(r.Msg.Inner, "<") &&
		strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(r.Msg.Text), "."), "There are no changes to commit")
	if len(r.Result.Jobs) == 0 && noChanges {
		return nil
	}
	if len(r.Result.Jobs) == 1 && !noChanges {
		receipt := r.Result.Jobs[0]
		job := strings.TrimSpace(receipt.Text)
		if n, err := strconv.ParseUint(job, 10, 64); err == nil && n > 0 && strconv.FormatUint(n, 10) == job && !strings.Contains(receipt.Inner, "<") && len(receipt.IDs) == 0 && len(receipt.Types) == 0 && len(receipt.Statuses) == 0 && len(receipt.Results) == 0 {
			return d.waitCommit(ctx, job)
		}
	}
	return devmsg.OutcomeUnknown("paloalto: commit response did not confirm no changes or a valid job", nil)
}

// waitCommit polls a commit job until it finishes or CommitTimeout is over;
// a request still waiting for its answer then is cut off.
func (d *Device) waitCommit(ctx context.Context, job string) error {
	poll, cancel := context.WithTimeout(ctx, d.cfg.CommitTimeout)
	defer cancel()
	op := "paloalto: commit job " + job
	status := "unknown"
	var away error // the last poll that found the web server gone
	timedOut := func() error {
		if err := ctx.Err(); err != nil {
			return devmsg.OutcomeUnknown(op, err)
		}
		if away != nil {
			return devmsg.OutcomeUnknown(fmt.Sprintf("%s: no answer after %s, check it on the firewall (show jobs id %s)", op, d.cfg.CommitTimeout, job), errors.Join(poll.Err(), away))
		}
		return devmsg.OutcomeUnknown(fmt.Sprintf("%s still %q after %s; check it on the firewall (show jobs id %s)", op, status, d.cfg.CommitTimeout, job), poll.Err())
	}
	for {
		select {
		case <-poll.Done():
			return timedOut()
		case <-time.After(d.cfg.pollEvery):
		}
		r, err := d.do(poll, url.Values{"type": {"op"}, "cmd": {"<show><jobs><id>" + job + "</id></jobs></show>"}}, nil)
		if poll.Err() != nil {
			return timedOut()
		}
		if err != nil {
			// The commit may restart the web server. Only the bounded
			// status read is retried; the mutation is never repeated.
			if webServerAway(err) {
				away = err
				continue
			}
			return devmsg.OutcomeUnknown(op, err)
		}
		away = nil
		// The documented job reply identifies the same job. Missing,
		// multiple, mismatched or contradictory rows are not success.
		// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
		if len(r.Result.Jobs) != 1 {
			return devmsg.OutcomeUnknown(op, errors.New("invalid job count"))
		}
		j := r.Result.Jobs[0]
		if strings.TrimSpace(j.Text) != "" || len(j.IDs) != 1 || strings.TrimSpace(string(j.IDs[0])) != job || len(j.Types) != 1 || j.Types[0] != "Commit" || len(j.Statuses) != 1 || len(j.Results) > 1 {
			return devmsg.OutcomeUnknown(op, errors.New("unconfirmed job identity or state"))
		}
		status = string(j.Statuses[0])
		if status == "FIN" && len(j.Results) == 1 {
			switch j.Results[0] {
			case "OK":
				return nil
			case "FAIL":
				return fmt.Errorf("%s finished with FAIL", op)
			}
		}
		if status == "PEND" || status == "ACT" {
			continue
		}
		return devmsg.OutcomeUnknown(op, errors.New("unconfirmed job state"))
	}
}
