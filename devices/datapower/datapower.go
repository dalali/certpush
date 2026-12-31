// Package datapower installs a certificate in an existing dedicated IBM
// DataPower web-management TLS server profile. The REST management service
// must use a separate profile. Old certificate sets are retained for rollback.
//
// The last step saves the default domain. DataPower saves a domain's whole
// running configuration, so every pending change in it is saved with
// certpush's, whoever made it. Run certpush in a maintenance window of its
// own, with no other changes pending; CERTPUSH_DATAPOWER_ALLOW_SAVE_DEFAULT
// says that you accept that.
//
// Don't change the profile, or run certpush for it a second time, while a run
// is under way: make such changes before it or after it. certpush reads the
// profile again before it switches or restores the credentials, and leaves
// one alone that somebody else changed. But reading and writing are separate
// calls, not one conditional update, so a change that falls between the two
// is overwritten.
package datapower

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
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
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
)

const (
	configBase = "/mgmt/config/default/"
	guiPath    = configBase + "WebGUI/WebGUI-Settings"
	restPath   = configBase + "RestMgmtInterface/RestMgmt-Settings"
	filePath   = "/mgmt/filestore/default/cert"
	savePath   = "/mgmt/actionqueue/default"
)

// Profile names accepted here are also safe unescaped path components.
var objectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$`)

type Config struct {
	BaseURL, Username, Password, CAFile, Profile, VerifyAddr string
	// AllowSaveDefault explicitly authorizes persisting the entire default
	// domain's running configuration; DataPower does not save a single object.
	AllowSaveDefault bool
}

var EnvVars = []string{
	"CERTPUSH_DATAPOWER_URL", "CERTPUSH_DATAPOWER_USERNAME", "CERTPUSH_DATAPOWER_PASSWORD",
	"CERTPUSH_DATAPOWER_CA_FILE (optional)", "CERTPUSH_DATAPOWER_PROFILE", "CERTPUSH_DATAPOWER_VERIFY_ADDR",
	"CERTPUSH_DATAPOWER_ALLOW_SAVE_DEFAULT (required; persists the default domain's configuration)",
}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("datapower", "DATAPOWER")
	return Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true),
		CAFile: r.Str("CA_FILE", false), Profile: r.Str("PROFILE", true), VerifyAddr: r.Str("VERIFY_ADDR", true),
		AllowSaveDefault: r.Bool("ALLOW_SAVE_DEFAULT", false)}, r.Err()
}

type Device struct {
	cfg           Config
	origin        string
	client        *http.Client
	verifyTimeout time.Duration
	verify        func(ctx context.Context, addr, serverName string, certPEM []byte) error
	mu            sync.Mutex
}

var _ certpush.Uploader = (*Device)(nil)

func portOK(p string) bool { n, e := strconv.ParseUint(p, 10, 16); return e == nil && n != 0 }

func New(c Config) (*Device, error) {
	u, e := url.Parse(c.BaseURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || strings.Contains(c.BaseURL, "#") {
		return nil, errors.New("datapower: a bare HTTPS API origin is required")
	}
	port := u.Port()
	if port == "" {
		port = "5554"
	}
	if !portOK(port) {
		return nil, errors.New("datapower: invalid API port")
	}
	host, p, e := net.SplitHostPort(c.VerifyAddr)
	if e != nil || host == "" || !portOK(p) || strings.ContainsAny(host, " /?#\t\r\n") {
		return nil, errors.New("datapower: the web listener must be a host:port")
	}
	if !objectName.MatchString(c.Profile) {
		return nil, errors.New("datapower: specify a dedicated web-management TLS server profile")
	}
	if strings.TrimSpace(c.Username) == "" || strings.Contains(c.Username, ":") || c.Password == "" {
		return nil, errors.New("datapower: valid Basic authentication credentials are required")
	}
	if !c.AllowSaveDefault {
		return nil, errors.New("datapower: set CERTPUSH_DATAPOWER_ALLOW_SAVE_DEFAULT only if certpush may save all running changes in the default domain")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, errors.New("datapower: cannot read API CA file")
		}
		p, e := x509.SystemCertPool()
		if e != nil || !p.AppendCertsFromPEM(b) {
			return nil, errors.New("datapower: cannot load API CA file")
		}
		tc.RootCAs = p
	}
	return &Device{cfg: c, origin: "https://" + net.JoinHostPort(u.Hostname(), port), verifyTimeout: 45 * time.Second, verify: certpush.Verify,
		client: &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (*Device) Name() string      { return "datapower" }
func (d *Device) Address() string { return d.cfg.VerifyAddr }

type payload map[string]any
type reply map[string]json.RawMessage

// validObject rejects duplicate/case-conflicting keys throughout a receipt,
// including nested profile references and staged object/file readback.
// A complete single JSON object is required; unknown fields are not printed.
func validObject(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 64 {
			return false
		}
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := make(map[string]bool)
			for dec.More() {
				key, err := dec.Token()
				k, ok := key.(string)
				fold := strings.ToLower(k)
				if err != nil || !ok || seen[fold] || !value(depth+1) {
					return false
				}
				seen[fold] = true
			}
			end, err := dec.Token()
			return err == nil && end == json.Delim('}')
		case json.Delim('['):
			for dec.More() {
				if !value(depth + 1) {
					return false
				}
			}
			end, err := dec.Token()
			return err == nil && end == json.Delim(']')
		default:
			_, delim := tok.(json.Delim)
			return !delim
		}
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || trimmed[0] != '{' || !value(0) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

// transportCause projects only fixed diagnostic facts. Never retain the raw
// request URL, certificate contents or device text in the unwrapped tree.
func transportCause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded,
		io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET,
		syscall.ECONNREFUSED, syscall.EPIPE, http.ErrSchemeMismatch} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) {
		facts = append(facts, &tls.CertificateVerificationError{Err: errors.New("TLS certificate verification failed")})
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns != nil {
		facts = append(facts, &net.DNSError{Err: "DNS lookup failed", IsTimeout: dns.IsTimeout, IsNotFound: dns.IsNotFound})
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, context.DeadlineExceeded)
	}
	if len(facts) == 0 {
		return &net.OpError{Op: "request", Err: errors.New("DataPower request or response failed")}
	}
	return errors.Join(facts...)
}

// call's errors are certpush's own words only: never what the device wrote.
func (d *Device) call(ctx context.Context, method, path, op string, in any) (reply, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mutation := method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete
	unknown := func(detail string, cause error) error {
		if mutation {
			return devmsg.OutcomeUnknown("datapower: "+op+detail, errors.Join(cause, ctx.Err()))
		}
		return devmsg.Upload("datapower: "+op+detail, errors.Join(cause, ctx.Err()))
	}
	var body io.Reader
	if in != nil {
		b, e := json.Marshal(in)
		if e != nil {
			return nil, devmsg.Own("datapower: cannot encode API request")
		}
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, d.origin+path, body)
	if e != nil {
		return nil, devmsg.Own("datapower: cannot build API request")
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if mutation {
		req.GetBody = nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, e := client.Do(req)
	if e != nil {
		return nil, unknown(" response unavailable", transportCause(e))
	}
	defer resp.Body.Close()
	const limit = 4 << 20 // a listing of the certificate storage can be long
	if !mutation && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, statusError{op, resp.StatusCode}
	}
	b, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	e = transportCause(readErr)
	if len(b) > limit || (resp.ContentLength > 0 && int64(len(b)) != resp.ContentLength) {
		e = errors.Join(e, errors.New("incomplete or oversized DataPower response"))
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		status := statusError{op, resp.StatusCode}
		// A staged create can have taken effect despite an HTTP error.
		// In particular, a generic rejection doesn't prove that an object
		// using already staged files is absent or that the write quiesced.
		stageCreate := method == http.MethodPost && (path == filePath ||
			path == configBase+"CryptoKey" || path == configBase+"CryptoCertificate" || path == configBase+"CryptoIdentCred")
		// An unambiguous, complete plain authentication/permission refusal
		// is useful on other mutations; a structured or unreadable reply
		// might contain conflicting evidence. Never treat intermediary
		// statuses or other generic HTTP errors as confirmation of absence.
		trimmed := bytes.TrimSpace(b)
		declaredJSON := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "json") ||
			bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("["))
		if stageCreate || e != nil || declaredJSON ||
			(resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden) {
			return nil, unknown("", errors.Join(status, e))
		}
		return nil, status
	}
	var r reply
	if e != nil || !validObject(b) || json.Unmarshal(b, &r) != nil || r == nil {
		if e == nil {
			e = errors.New("invalid API reply")
		}
		return nil, unknown(" returned invalid JSON", e)
	}
	for k, raw := range r {
		switch strings.ToLower(k) {
		case "error", "errors", "error-code", "error-message":
			if string(raw) != "null" {
				return nil, unknown(" reported an API error", errors.New("API error receipt"))
			}
		}
	}
	return r, nil
}

// statusError is an answer that isn't a success, in certpush's own words.
type statusError struct {
	op   string
	code int
}

func (e statusError) Error() string {
	return fmt.Sprintf("datapower: %s returned HTTP %d", e.op, e.code)
}
func (e statusError) SafeError() string { return e.Error() }
func (e statusError) HTTPStatus() int   { return e.code }

func text(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var ref struct {
		Value string `json:"value"`
	}
	_ = json.Unmarshal(raw, &ref)
	return ref.Value
}

func component(raw json.RawMessage) reply { var r reply; _ = json.Unmarshal(raw, &r); return r }

// IBM's WebGUI and REST management procedures describe separate TLS profiles:
// https://www.ibm.com/support/pages/steps-update-custom-certificate-used-datapower-webgui-web-management-service-ova-or-standalonephysical-datapower
// https://www.ibm.com/docs/en/datapower-gateway/10.6.x?topic=interface-managing-rest-management
func (d *Device) checkBindings(ctx context.Context) error {
	gui, e := d.call(ctx, http.MethodGet, guiPath, "read web management binding", nil)
	if e != nil {
		return e
	}
	g := component(gui["WebGUI"])
	if alternate, present := g["SSLConfigType"]; (present && text(alternate) != "server") ||
		text(g["SSLServerConfigType"]) != "server" || text(g["SSLServer"]) != d.cfg.Profile {
		return errors.New("datapower: selected profile is not the web management service's dedicated TLS server profile")
	}
	api, e := d.call(ctx, http.MethodGet, restPath, "read REST management binding", nil)
	if e != nil {
		return e
	}
	a := component(api["RestMgmtInterface"])
	kind, first := a["SSLConfigType"]
	alternate, second := a["SSLServerConfigType"]
	// Both spellings are documented across management interfaces. If
	// present they must agree rather than letting one hide a conflict.
	ref := text(a["SSLServer"])
	if a == nil || (!first && !second) || (first && text(kind) != "server") ||
		(second && text(alternate) != "server") || !objectName.MatchString(ref) || ref == d.cfg.Profile {
		return errors.New("datapower: use a separate non-SNI TLS profile for REST management; refusing to change its certificate")
	}
	return nil
}

func parseChain(full []byte) ([][]byte, []*x509.Certificate, error) {
	var out [][]byte
	var parsed []*x509.Certificate
	if len(full) > 1<<20 {
		return nil, nil, errors.New("datapower: certificate bundle is too large")
	}
	for b := bytes.TrimSpace(full); len(b) != 0; b = bytes.TrimSpace(b) {
		if !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) || len(out) == 11 {
			return nil, nil, errors.New("datapower: expected a PEM leaf with at most ten intermediates")
		}
		block, rest := pem.Decode(b)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return nil, nil, errors.New("datapower: invalid certificate PEM")
		}
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil || (len(out) == 0 && c.IsCA) || (len(out) > 0 && (!c.IsCA || parsed[len(parsed)-1].CheckSignatureFrom(c) != nil)) {
			return nil, nil, errors.New("datapower: expected leaf and valid issuers in leaf-first order")
		}
		out = append(out, pem.EncodeToMemory(block))
		parsed = append(parsed, c)
		b = rest
	}
	if len(out) == 0 {
		return nil, nil, errors.New("datapower: missing leaf")
	}
	return out, parsed, nil
}

// PUT activates only the Idcred property on the existing profile. The
// previous key/cert objects and all unrelated TLS settings are left intact.
func (d *Device) Install(ctx context.Context, c certpush.Certificate) (retErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	chain := c.FullChain()
	parts, parsed, e := parseChain(chain)
	if e != nil {
		return e
	}
	if len(c.KeyPEM) > 1<<20 {
		return errors.New("datapower: private key is too large")
	}
	if _, e = tls.X509KeyPair(chain, c.KeyPEM); e != nil {
		return errors.New("datapower: a matching PEM certificate and private key are required")
	}
	host, _, _ := net.SplitHostPort(d.cfg.VerifyAddr)
	sni := host
	if parsed[0].VerifyHostname(host) != nil {
		if net.ParseIP(host) == nil || len(parsed[0].DNSNames) == 0 {
			return errors.New("datapower: leaf does not name the web management listener")
		}
		sni = parsed[0].DNSNames[0]
	}
	if e = d.checkBindings(ctx); e != nil {
		return e
	}
	prop := configBase + "SSLServerProfile/" + d.cfg.Profile + "/Idcred"
	original, e := d.call(ctx, http.MethodGet, prop, "read profile credentials", nil)
	if e != nil {
		return e
	}
	old := text(original["Idcred"])
	if old == "" {
		return errors.New("datapower: selected server profile lacks existing identification credentials")
	}
	var rnd [8]byte
	if _, e = rand.Read(rnd[:]); e != nil {
		return errors.New("datapower: cannot name staged credentials")
	}
	name := "cp-" + hex.EncodeToString(rnd[:])
	var staged []string
	safeToRemove := true
	defer func() {
		if retErr == nil || !safeToRemove || errors.Is(retErr, certpush.ErrOutcomeUnknown) || len(staged) == 0 {
			return
		}
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer stop()
		// Reconfirm that this run's credentials are not selected even
		// after a preactivation failure. A later third-party change or
		// lost readback is not proof that our resources are unused.
		active, err := d.call(cleanup, http.MethodGet, prop, "reconfirm previous credentials before cleanup", nil)
		if err != nil || text(active["Idcred"]) != old {
			retErr = devmsg.OutcomeUnknown("datapower: previous binding could not be reconfirmed; staged credentials retained", errors.Join(retErr, err))
			return
		}
		if !d.removeStaged(cleanup, staged) {
			retErr = fmt.Errorf("%w; cleanup of this run's staged resources was not confirmed", retErr)
		}
	}()
	if e = d.stage(ctx, "CryptoKey", name+"-key", c.KeyPEM, &staged); e != nil {
		return devmsg.Upload("datapower: stage key", e)
	}
	if e = d.stage(ctx, "CryptoCertificate", name+"-leaf", parts[0], &staged); e != nil {
		return e
	}
	cas := make([]payload, 0, len(parts)-1)
	for i := 1; i < len(parts); i++ {
		// A self-signed root need not be sent by the server.
		if i == len(parts)-1 && parsed[i].CheckSignatureFrom(parsed[i]) == nil && bytes.Equal(parsed[i].RawIssuer, parsed[i].RawSubject) {
			break
		}
		alias := name + "-ca" + strconv.Itoa(i)
		if e = d.stage(ctx, "CryptoCertificate", alias, parts[i], &staged); e != nil {
			return e
		}
		cas = append(cas, payload{"value": alias})
	}
	// IBM describes the private key, leaf and trust-chain relationships:
	// https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=connections-creating-identification-credentials
	if e = d.create(ctx, "CryptoIdentCred", name, payload{"name": name, "mAdminState": "enabled", "Key": name + "-key", "Certificate": name + "-leaf", "CA": cas}, &staged); e != nil {
		return e
	}
	if e = d.checkBindings(ctx); e != nil {
		return devmsg.OutcomeUnknown("datapower: dedicated management bindings could not be reconfirmed; staged credentials retained", e)
	}
	current, e := d.call(ctx, http.MethodGet, prop, "recheck profile credentials", nil)
	if e != nil || text(current["Idcred"]) != old {
		return devmsg.OutcomeUnknown("datapower: profile changed or could not be confirmed while staging credentials; refused to replace it", e)
	}
	// Property PUT removes embedded links, preserving the reference form read.
	// https://www.ibm.com/support/pages/part-2-configuration-management
	reference := func(name string) any {
		if bytes.HasPrefix(bytes.TrimSpace(current["Idcred"]), []byte("{")) {
			return payload{"value": name}
		}
		return name
	}
	// A switch with an uncertain outcome may still reference these objects.
	safeToRemove = false
	if _, e = d.call(ctx, http.MethodPut, prop, "switch profile credentials", payload{"Idcred": reference(name)}); e != nil {
		return fmt.Errorf("datapower: activation not confirmed; inspect the served certificate before retrying: %w", e)
	}
	active, e := d.call(ctx, http.MethodGet, prop, "confirm profile credentials", nil)
	if e != nil || text(active["Idcred"]) != name {
		return devmsg.OutcomeUnknown("datapower: active profile credentials not confirmed; configuration not saved", e)
	}
	wait, cancel := context.WithTimeout(ctx, d.verifyTimeout)
	defer cancel()
	if verifyErr := d.verify(wait, d.Address(), sni, parts[0]); verifyErr != nil {
		// Put the previous credentials back, also when ctx has ended.
		back, stop := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer stop()
		// Only this run's own change is taken back, not one that somebody
		// made since.
		if e := d.checkBindings(back); e != nil {
			return devmsg.OutcomeUnknown("datapower: new web certificate not verified; dedicated management bindings could not be reconfirmed, so it was left alone", errors.Join(verifyErr, e))
		}
		now, e := d.call(back, http.MethodGet, prop, "read profile credentials before restoring", nil)
		if e != nil {
			return devmsg.OutcomeUnknown("datapower: new web certificate not verified, and the running profile could not be read, so it was left alone; configuration not saved, inspect the running profile before retrying", errors.Join(verifyErr, e))
		}
		if text(now["Idcred"]) != name {
			return devmsg.OutcomeUnknown("datapower: new web certificate not verified; somebody else changed the running profile meanwhile, so it was left alone, and certpush saved nothing", verifyErr)
		}
		_, e = d.call(back, http.MethodPut, prop, "restore profile credentials", payload{"Idcred": reference(old)})
		if e == nil {
			active, e = d.call(back, http.MethodGet, prop, "confirm restored credentials", nil)
		}
		if e != nil || text(active["Idcred"]) != old {
			return devmsg.OutcomeUnknown("datapower: new web certificate not verified and the previous credentials could not be restored; configuration not saved, inspect the running profile before retrying", errors.Join(verifyErr, e))
		}
		safeToRemove = true
		return devmsg.Upload("datapower: new web certificate not verified; configuration not saved, and the previous credentials are back in the running profile", verifyErr)
	}
	// SaveConfig applies to the whole default domain, not only this profile.
	// https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=interface-samples-that-use-rest-management
	if e = d.checkBindings(ctx); e != nil {
		return devmsg.OutcomeUnknown("datapower: dedicated management bindings could not be reconfirmed before saving; configuration not saved", e)
	}
	active, e = d.call(ctx, http.MethodGet, prop, "reconfirm profile credentials before saving", nil)
	if e != nil || text(active["Idcred"]) != name {
		return devmsg.OutcomeUnknown("datapower: active profile changed or could not be reconfirmed before saving; configuration not saved", e)
	}
	r, e := d.call(ctx, http.MethodPost, savePath, "save default domain", payload{"SaveConfig": "0"})
	if e != nil {
		return devmsg.OutcomeUnknown("datapower: certificate served, but persistence not confirmed", e)
	}
	if text(r["SaveConfig"]) != "Operation completed." {
		return devmsg.OutcomeUnknown("datapower: certificate served, but SaveConfig did not confirm completion", nil)
	}
	return nil
}

// IBM's public pages word the same success in more than one way and put it in
// more than one place: under the new file's name in one, under a general field
// in the other. What they agree on is that a failure is answered with an
// error. So certpush takes an answer without one as "done", whatever its
// words, and then looks for what it made, by name, before anything uses it.
// https://www.ibm.com/support/pages/part-3-file-and-directory-management
// https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=interface-samples-that-use-rest-management

// retainedStage reports the locally generated attempted resource without
// printing any private key, certificate data or device-provided names. An
// ambiguous stage never authorizes cleanup of its confirmed dependencies.
func retainedStage(ctx context.Context, op, name string, cause error) error {
	detail := ""
	if objectName.MatchString(name) {
		detail = " (" + name + ")"
	}
	return devmsg.OutcomeUnknown("datapower: "+op+detail+"; retain this attempt's staged resources and inspect references before manual removal", errors.Join(cause, ctx.Err()))
}

func (d *Device) stage(ctx context.Context, kind, name string, b []byte, staged *[]string) error {
	path := name + ".pem" // record the intended name before dispatch
	// IBM recommends POST to avoid overwriting an existing file:
	// https://www.ibm.com/support/pages/part-3-file-and-directory-management
	if _, e := d.call(ctx, http.MethodPost, filePath, "stage PEM in private certificate storage", payload{"file": payload{"name": path, "content": b}}); e != nil {
		if errors.Is(e, certpush.ErrOutcomeUnknown) {
			return retainedStage(ctx, "private file creation not confirmed", path, e)
		}
		return e
	}
	// The cleanup inventory includes only acknowledged creations, never an
	// unconfirmed target whose ownership cannot be proved.
	*staged = append(*staged, filePath+"/"+path)
	there, e := d.stored(ctx, path)
	if e != nil || !there {
		return retainedStage(ctx, "private file creation not confirmed", path, e)
	}
	return d.create(ctx, kind, name, payload{"name": name, "mAdminState": "enabled", "Filename": "cert:///" + path}, staged)
}

// stored says whether the certificate storage lists the file. IBM shows one
// file as an object; several are read as a list of them.
func (d *Device) stored(ctx context.Context, name string) (bool, error) {
	r, e := d.call(ctx, http.MethodGet, filePath, "list private certificate storage", nil)
	if e != nil {
		return false, e
	}
	unreadable := devmsg.Own("datapower: the listing of the private certificate storage is not readable")
	location := component(component(r["filestore"])["location"])
	if location == nil {
		return false, unreadable
	}
	raw, some := location["file"]
	if !some {
		return false, nil // no files
	}
	var files []reply
	if json.Unmarshal(raw, &files) != nil {
		files = []reply{component(raw)}
	}
	if files == nil {
		return false, unreadable
	}
	found := false
	for _, f := range files {
		switch text(f["name"]) {
		case "":
			return false, unreadable
		case name:
			if found {
				return false, unreadable
			}
			found = true
		}
	}
	return found, nil
}

// IBM REST configuration management, object creation, reading and deletion:
// https://www.ibm.com/support/pages/part-2-configuration-management
func (d *Device) create(ctx context.Context, kind, name string, values payload, staged *[]string) error {
	path := configBase + kind + "/" + name // intended resource, before dispatch
	if _, e := d.call(ctx, http.MethodPost, configBase+kind, "create staged crypto object", payload{kind: values}); e != nil {
		if errors.Is(e, certpush.ErrOutcomeUnknown) {
			return retainedStage(ctx, "crypto object creation not confirmed", name, e)
		}
		return e
	}
	*staged = append(*staged, path)
	r, e := d.call(ctx, http.MethodGet, path, "read staged crypto object", nil)
	if e != nil {
		return retainedStage(ctx, "crypto object creation not confirmed", name, e)
	}
	o := component(r[kind])
	for _, k := range []string{"name", "Filename", "Key", "Certificate"} {
		if want, ok := values[k]; ok && text(o[k]) != want {
			return retainedStage(ctx, "crypto object creation not confirmed", name, nil)
		}
	}
	return nil
}

// removeStaged deletes only this run's own creations, in reverse dependency
// order. It stops at the first one that isn't gone afterwards, so that
// nothing is removed that something else may still use.
func (d *Device) removeStaged(ctx context.Context, staged []string) bool {
	for i := len(staged) - 1; i >= 0; i-- {
		if _, err := d.call(ctx, http.MethodDelete, staged[i], "remove unused staged resource", nil); err != nil {
			return false
		}
		if !d.gone(ctx, staged[i]) {
			return false
		}
	}
	return true
}

// gone reports whether a staged file is no longer listed, or a staged object
// can no longer be found. Any other answer counts as "still there".
func (d *Device) gone(ctx context.Context, path string) bool {
	if name, ok := strings.CutPrefix(path, filePath+"/"); ok {
		there, err := d.stored(ctx, name)
		return err == nil && !there
	}
	_, err := d.call(ctx, http.MethodGet, path, "look for removed crypto object", nil)
	var s statusError
	return errors.As(err, &s) && s.code == http.StatusNotFound
}
