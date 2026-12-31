// Package sonicwall imports a certificate and key into a SonicWall firewall
// running SonicOS 7 through the SonicOS API and makes it the HTTPS
// management certificate.
//
// Every run imports the certificate as a PKCS#12 file (leaf, key and chain,
// so SonicOS also gets the intermediate CA certificates), points web
// management at it with PUT /api/sonicos/administration/global, and commits
// the pending configuration. The certificate is named after itself,
// <prefix>-<end date>-<fingerprint>: when the firewall refuses to import it
// again, the one that is there already is used, and then the web server has
// to serve this very certificate before the run counts as done.
// SonicOS can only use a certificate that it can validate, so the CA's root
// certificate has to be on the firewall, in its own list or imported once.
// The certificate in use is never touched before the new one is committed.
// Older certpush certificates are left in place: the delete call is not in
// any SonicWall document this provider could read, so remove them in
// Device > Settings > Certificates.
//
// Supported versions: SonicOS 7.x (Gen7). SonicOS 6.5 is not supported:
// SonicWall engineering stated that Gen6 imports certificates only from an
// FTP or SCP server, not through a direct API upload. SonicOS 8 is expected
// to work the same way but is unconfirmed. The SonicOS API must be enabled
// with HTTP Basic authentication (Device > Settings > Administration >
// Audit/SonicOS API).
//
// The commit applies every pending change, so the provider stops before
// changing anything when GET /api/sonicos/config/pending lists changes it
// did not make.
//
// Only one administrator can be in configuration mode at a time. If the GUI
// or another API client holds it, certpush stops; Override (CERTPUSH_SONICWALL_
// OVERRIDE) logs the API in with override, which pre-empts that session. A
// login without override can start outside configuration mode although nobody
// holds it, and then certpush switches to it (POST /api/sonicos/config-mode).
//
// Documentation used:
//   - SonicOS 7 API Reference Guide (authentication with POST /api/sonicos/auth,
//     logout with DELETE /api/sonicos/auth, commit with POST
//     /api/sonicos/config/pending, the status response format, override):
//     https://assets-cms.sonicwall.com/technical-documentation/pdf/sonicos-7-0-0-0-api/sonicos-7-0-0-0-api.pdf
//   - Introduction to SonicOS API (enabling the API, one session at a time):
//     https://www.sonicwall.com/support/knowledge-base/kA1VN0000000FGr0AM
//   - Configuration mode (config_mode and curr_config_type in the login's
//     answer, and the switch), as given by SonicWall staff:
//     https://community.sonicwall.com/technology-and-support/discussion/comment/10885
//   - Only a validated certificate can be chosen, and validation needs the
//     CA certificates on the firewall:
//     https://www.sonicwall.com/support/knowledge-base/troubleshooting-sonicwall-ssl-certificate-validation-and-browser-trust-warnings/kA1VN000001xK6z0AE
//   - Certificate import (PUT /api/sonicos/import/certificates/cert-key-pair/
//     name/{name}/password/{password} with the PKCS#12 file as multipart
//     form data), as given by SonicWall staff, and the per-model API
//     reference at https://sonicos-api.sonicwall.com:
//     https://community.sonicwall.com/technology-and-support/discussion/2426/import-certificate-via-sonicos-api
//     and, when that shape is refused, the SonicOS 7.3 shape of the
//     community script https://gist.github.com/John-A-West/d0b61f354db8b4c7560f88239f802da0
//     (no password in the path; multipart parts certPasswd, then
//     certificate.exp)
//   - Web management certificate (PUT /administration/global with
//     administration.web_management.certificate.name) and commit, as given
//     by SonicWall staff:
//     https://community.sonicwall.com/technology-and-support/discussion/3842/sonicos-api-endpoint-for-importing-ssl-certificate
//   - Certificate import in the GUI (PKCS#12 with key):
//     https://sonicwall.com/support/technical-documentation/docs/sonicos-7-1-device_settings/Content/Certificates/certificates-local-importing.htm
package sonicwall

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one SonicWall firewall.
type Config struct {
	// BaseURL is the management address, for example https://fw01.example.com.
	BaseURL  string
	Username string
	Password string
	// NamePrefix names imported certificates. Default "certpush".
	NamePrefix string
	// Override logs in with override, pre-empting an administrator who is
	// in configuration mode in the GUI or another API session.
	Override bool
	// ImportForm is the shape of the import request: "7.0" (the default)
	// or "7.3"; see importP12. SonicWall documents no answer that says the
	// other shape is wanted, so certpush doesn't switch by itself.
	ImportForm string
	Insecure   bool
	HTTPClient *http.Client
	password   func() string
	settle     time.Duration // how long the web server gets to come back
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_SONICWALL_URL", "CERTPUSH_SONICWALL_USERNAME", "CERTPUSH_SONICWALL_PASSWORD",
	"CERTPUSH_SONICWALL_NAME_PREFIX (optional, default certpush)", "CERTPUSH_SONICWALL_OVERRIDE (optional)",
	"CERTPUSH_SONICWALL_IMPORT_FORM (optional: 7.0, the default, or 7.3 for SonicOS 7.3 and later)", "CERTPUSH_SONICWALL_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_SONICWALL_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("sonicwall", "SONICWALL")
	c := Config{
		BaseURL:    r.Str("URL", true),
		Username:   r.Str("USERNAME", true),
		Password:   r.Str("PASSWORD", true),
		NamePrefix: r.Default("NAME_PREFIX", "certpush"),
		Override:   r.Bool("OVERRIDE", false),
		ImportForm: r.Default("IMPORT_FORM", "7.0"),
		Insecure:   r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a SonicWall firewall.
type Device struct {
	cfg  Config
	base *url.URL
	auth string
}

var _ certpush.Uploader = (*Device)(nil)

var prefixRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// New returns a SonicWall device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("sonicwall", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("sonicwall: username and password are required")
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	switch cfg.ImportForm {
	case "":
		cfg.ImportForm = "7.0"
	case "7.0", "7.3":
	default:
		return nil, fmt.Errorf("sonicwall: the import form %q is not 7.0 or 7.3", cfg.ImportForm)
	}
	// The name goes into the URL path; SonicWall staff reported trouble
	// with names that need escaping.
	if !prefixRE.MatchString(cfg.NamePrefix) {
		return nil, fmt.Errorf("sonicwall: name prefix %q may only use letters, digits, '.', '_' and '-'", cfg.NamePrefix)
	}
	if cfg.settle <= 0 {
		cfg.settle = time.Minute
	}
	if cfg.password == nil {
		cfg.password = randomPassword
	}
	return &Device{cfg: cfg, base: u,
		auth: "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Username+":"+cfg.Password))}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "sonicwall" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

func randomPassword() string {
	const letters = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var b strings.Builder
	for i := 0; i < 24; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			panic(err)
		}
		b.WriteByte(letters[n.Int64()])
	}
	return b.String()
}

// status is the "status" object of a SonicOS API answer: a success flag and
// a list of info entries, each with a level, a code such as E_OK and a
// message.
type status struct {
	Status struct {
		Success *bool `json:"success"`
		Info    []struct {
			Level   string `json:"level"`
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"info"`
	} `json:"status"`
}

func (s status) String() string {
	var parts []string
	for _, i := range s.Status.Info {
		parts = append(parts, strings.TrimSpace(i.Code+" "+i.Message))
	}
	return strings.Join(parts, "; ")
}

// codes is " (codes E_X, E_Y)" for the status codes SonicOS answered with,
// which the API guide documents, or "" when there are none.
func (s status) codes() string {
	var c []string
	for _, i := range s.Status.Info {
		if code := devmsg.Short(i.Code); code != "" && len(code) <= 40 && !strings.ContainsAny(code, " :") {
			c = append(c, code)
		}
	}
	if len(c) == 0 {
		return ""
	}
	return " (code " + strings.Join(c, ", ") + ")"
}

// answered is an error for an answer in which SonicOS said that the call
// failed, with the codes it gave.
type answered struct {
	error
	codes []string
}

func (e *answered) Unwrap() error     { return e.error }
func (e *answered) SafeError() string { return devmsg.Safe(e.error) }

// failed marks err with the codes when SonicOS's status object says plainly
// that the call failed.
func (s status) failed(err error) error {
	if s.Status.Success == nil || *s.Status.Success {
		return err
	}
	e := &answered{error: err}
	for _, i := range s.Status.Info {
		e.codes = append(e.codes, strings.TrimSpace(i.Code))
	}
	return e
}

// session is one logged-in API session.
type session struct {
	d      *Device
	client *http.Client
	auth   map[string]any // the login's answer
}

func (d *Device) newClient() *http.Client {
	base := d.cfg.HTTPClient
	if base == nil {
		base = httpx.Client(d.cfg.Insecure)
	} else {
		// A caller's own client gets the same rule on redirects.
		base = httpx.SameHostRedirects(base)
	}
	c := *base
	if c.Jar == nil {
		c.Jar, _ = cookiejar.New(nil)
	}
	return &c
}

// do sends a request and checks both the HTTP status and status.success.
func (s *session) do(ctx context.Context, method, path, contentType string, body []byte) (map[string]any, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.d.base.String()+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", s.d.auth)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	data, err := httpx.Do(s.client, req)
	var st status
	parsed := json.Unmarshal(data, &st) == nil
	var raw map[string]any
	_ = json.Unmarshal(data, &raw)
	_, hasStatus := raw["status"]
	if err != nil {
		if parsed && len(st.Status.Info) > 0 {
			said := strings.TrimSpace(st.codes() + " " + st.String())
			var se *httpx.StatusError
			if errors.As(err, &se) {
				// Keep the HTTP status where errors.As finds it (a refused
				// login must stop the retry), without the body twice.
				return nil, st.failed(devmsg.WithSaid(&httpx.StatusError{Code: se.Code}, "", said))
			}
			return nil, devmsg.Said("HTTP 0", said)
		}
		return nil, err
	}
	// The API guide guarantees the status object for POST, PUT and DELETE
	// and for errors; a successful GET answers with the data alone.
	if method == http.MethodGet && parsed && !hasStatus {
		return raw, nil
	}
	// A missing or unreadable flag is not an explicit refusal. In
	// particular an import may already have been accepted. Do not echo
	// the unrecognized body or advise trying a different upload form.
	if !parsed || st.Status.Success == nil {
		// An inconclusive reply can arrive concurrently with cancellation.
		// Keep both markers without changing confirmed success or refusal.
		if cause := ctx.Err(); cause != nil {
			return nil, fmt.Errorf("%w: %w", errResultUnconfirmed, cause)
		}
		return nil, errResultUnconfirmed
	}
	if !*st.Status.Success {
		return nil, st.failed(devmsg.WithSaid(errReported, "", strings.TrimSpace(st.codes()+" "+st.String())))
	}
	return raw, nil
}

func (s *session) json(ctx context.Context, method, path string, body any) (map[string]any, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return s.do(ctx, method, path, "application/json", b)
}

func (d *Device) login(ctx context.Context) (*session, error) {
	s := &session{d: d, client: d.newClient()}
	var err error
	if s.auth, err = s.json(ctx, http.MethodPost, "/api/sonicos/auth", map[string]bool{"override": d.cfg.Override}); err != nil {
		return nil, fmt.Errorf("log in: %w", err)
	}
	return s, nil
}

// configMode switches a session that the firewall let in outside
// configuration mode, where it refuses every change. It never takes the mode
// from another administrator: only Override does.
func (s *session) configMode(ctx context.Context) error {
	if v, _ := findKey(s.auth, "config_mode"); !isWord(v, "no") {
		return nil
	}
	const hint = "log that session out, or set CERTPUSH_SONICWALL_OVERRIDE=true to take over"
	if v, ok := findKey(s.auth, "curr_config_type"); ok && !isWord(v, "none") && !isWord(v, "") {
		return errors.New("another administrator is in configuration mode, so nothing was changed; " + hint)
	}
	if _, err := s.do(ctx, http.MethodPost, "/api/sonicos/config-mode", "", nil); err != nil {
		return fmt.Errorf("could not switch to configuration mode, so nothing was changed (if another administrator holds it, %s): %w", hint, err)
	}
	return nil
}

func isWord(v any, word string) bool {
	s, ok := v.(string)
	return ok && strings.EqualFold(strings.TrimSpace(s), word)
}

func (s *session) logout() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, _ = s.do(ctx, http.MethodDelete, "/api/sonicos/auth", "", nil)
}

// cancelPending drops uncommitted changes (DELETE /api/sonicos/config/pending)
// so a failed run leaves nothing staged.
func (s *session) cancelPending() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, _ = s.do(ctx, http.MethodDelete, "/api/sonicos/config/pending", "", nil)
}

// findKey returns the first value stored under key anywhere in v.
func findKey(v any, key string) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		if x, ok := t[key]; ok {
			return x, true
		}
		for _, x := range t {
			if r, ok := findKey(x, key); ok {
				return r, true
			}
		}
	case []any:
		for _, x := range t {
			if r, ok := findKey(x, key); ok {
				return r, true
			}
		}
	}
	return nil, false
}

// restartStatus maps the documented commit states to safe constant text.
// Keep support for the boolean and FALSE responses used by some versions.
// https://www.sonicwall.com/support/knowledge-base/kA1VN0000000FGr0AM
func restartStatus(v any) (state string, known bool) {
	switch r := v.(type) {
	case nil:
		return "", true
	case bool:
		if r {
			return "TRUE", true
		}
		return "", true
	case string:
		state := strings.ToUpper(strings.TrimSpace(r))
		switch state {
		case "", "NONE", "FALSE":
			return "", true
		case "APPLIANCE", "CHASSIS", "CHASSIS_SHUTDOWN", "ALL_BLADES", "TRUE":
			return state, true
		}
	}
	return "", false
}

// importP12 uploads the PKCS#12 file. SonicOS 7 has been shown taking it in
// two shapes on the same endpoint:
//   - 7.0 (SonicWall staff, community thread 2426): the password in the
//     path, .../name/{name}/password/{password}, and the file as a
//     multipart part named "file";
//   - 7.3 (community script "SonicOS 7.3 Certificate Import"): no password
//     in the path, a "certPasswd" part first, then the file as a part named
//     "certificate.exp".
//
// Config.ImportForm picks the shape, and only that one is sent: no SonicWall
// document names an answer that means "send the other shape", and sending
// the key twice after an unclear answer could import it twice. A refused
// import (a rejection HTTP status, or an explicit status.success=false)
// gets a hint to try the other setting.
func (s *session) importP12(ctx context.Context, name, pass string, p12 []byte) error {
	base := "/api/sonicos/import/certificates/cert-key-pair/name/" + url.PathEscape(name)
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	path := base
	if s.d.cfg.ImportForm == "7.3" {
		if err := mw.WriteField("certPasswd", pass); err != nil {
			return err
		}
		if err := addFile(mw, "certificate.exp", name+".p12", p12); err != nil {
			return err
		}
	} else {
		if err := addFile(mw, "file", name+".p12", p12); err != nil {
			return err
		}
		path = base + "/password/" + url.PathEscape(pass)
	}
	if err := mw.Close(); err != nil {
		return err
	}
	_, err := s.do(ctx, http.MethodPut, path, mw.FormDataContentType(), form.Bytes())
	err = redactErr(err, pass) // a transport error prints the URL, password included
	if err == nil || ctx.Err() != nil {
		return err
	}
	if refused(err) {
		other := "7.3"
		if s.d.cfg.ImportForm == "7.3" {
			other = "7.0"
		}
		return devmsg.WithSaid(err, fmt.Sprintf("; the firewall refused the SonicOS %s import form, and nothing was committed (if it runs another release, try CERTPUSH_SONICWALL_IMPORT_FORM=%s)", s.d.cfg.ImportForm, other), "")
	}
	var se *httpx.StatusError
	if errors.As(err, &se) && se.Code < 500 {
		return err // a refused login or right
	}
	return devmsg.WithSaid(err, "; certpush can't tell whether the firewall took the certificate, so it was not sent again and nothing was committed", "")
}

// errReported is a SonicOS answer whose status object says it failed.
var errReported = devmsg.Own("SonicOS reported failure")

// errResultUnconfirmed marks a successful HTTP response without a usable
// SonicOS result, distinct from an explicitly refused mutation.
var errResultUnconfirmed = devmsg.Own("SonicOS response did not confirm the result")

// refused tells whether the firewall answered an import and refused it,
// other than for the login or the right.
func refused(err error) bool {
	var se *httpx.StatusError
	if errors.As(err, &se) {
		switch se.Code {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
			return false
		}
		return se.Code >= 400 && se.Code < 500
	}
	return errors.Is(err, errReported)
}

func addFile(mw *multipart.Writer, field, filename string, data []byte) error {
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, field, filename))
	h.Set("Content-Type", "application/octet-stream")
	part, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	_, err = part.Write(data)
	return err
}

// Install imports the certificate unless the firewall has it already, makes
// it the web management certificate and commits.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return errors.New("sonicwall: a private key is required")
	}
	pass := d.cfg.password()
	p12, err := encodePKCS12(cert.KeyPEM, cert.FullChain(), pass)
	if err != nil {
		return fmt.Errorf("sonicwall: build PKCS#12: %w", err)
	}
	leaf, err := certpush.LeafFromPEM(cert.CertPEM)
	if err != nil {
		return fmt.Errorf("sonicwall: %w", err)
	}
	sum := sha256.Sum256(leaf.Raw)
	name := fmt.Sprintf("%s-%s-%X", d.cfg.NamePrefix, leaf.NotAfter.UTC().Format("20060102"), sum[:4])

	s, err := d.login(ctx)
	if err != nil {
		return fmt.Errorf("sonicwall: %w", err)
	}
	defer s.logout()
	if err := s.configMode(ctx); err != nil {
		return fmt.Errorf("sonicwall: %w", err)
	}

	// The commit below applies every pending change. A new API session
	// starts with none (the API guide: pending configuration is canceled
	// when a session ends), so anything listed here was not made by
	// certpush: stop rather than commit it.
	// When the list can't be read, stop too: the commit could apply
	// someone else's staged changes.
	pend, err := s.do(ctx, http.MethodGet, "/api/sonicos/config/pending", "", nil)
	if err != nil {
		return fmt.Errorf("sonicwall: could not check for pending changes, so did not import (the commit would apply them too): %w", err)
	}
	delete(pend, "status")
	if len(pend) > 0 {
		// Only the names of the sections: the changes themselves can hold
		// another administrator's passwords or keys, and errors go to logs.
		return fmt.Errorf("sonicwall: changes not made by certpush are pending on the firewall (%d section(s)); commit or cancel them first", len(pend))
	}

	body := map[string]any{"administration": map[string]any{"web_management": map[string]any{
		"certificate": map[string]string{"name": name}}}}
	reused := false
	ierr := s.importP12(ctx, name, pass, p12)
	var se *httpx.StatusError
	switch answered := refused(ierr) || errors.As(ierr, &se) && se.Code == http.StatusInternalServerError; {
	case ierr != nil && (!answered || ctx.Err() != nil):
		return devmsg.Upload("sonicwall: import "+name, ierr)
	case ierr != nil:
		// An earlier run may have imported this very certificate. The
		// firewall refuses a name it doesn't know, and nothing changes then.
		if _, err := s.json(ctx, http.MethodPut, "/api/sonicos/administration/global", body); err != nil {
			// The change, if it got there at all, isn't committed.
			s.cancelPending()
			ierr = devmsg.Upload("sonicwall: import "+name, devmsg.WithSaid(ierr, fmt.Sprintf(
				" (SonicOS keeps every certificate it has imported: if old %s- ones have piled up, delete them in Device > Settings > Certificates)", d.cfg.NamePrefix), ""))
			if unknownName(err) {
				return ierr
			}
			return devmsg.Also(ierr, "and choosing the one an earlier run may have imported failed", err)
		}
		reused = true
	default:
		if err := s.choose(ctx, body); err != nil {
			s.cancelPending()
			hint := ""
			if unknownName(err) {
				hint = " (SonicOS offers a certificate only when it can validate it: import its CA's root certificate if the firewall doesn't have it, and check the firewall's clock)"
			}
			return fmt.Errorf("sonicwall: imported %s but could not set it for web management%s: %w", name, hint, err)
		}
	}
	out, err := s.do(ctx, http.MethodPost, "/api/sonicos/config/pending", "", nil)
	dropped, unconfirmed := httpx.ConnectionDropped(err), errors.Is(err, errResultUnconfirmed)
	if dropped || unconfirmed || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		// A reply that was lost or does not confirm the commit may come
		// after it applied. Read back without resending or cancelling it.
		if (dropped || unconfirmed) && ctx.Err() == nil {
			var original *session
			if unconfirmed {
				original = s // a usable connection can read back without another login
			}
			return d.afterUnclearCommit(ctx, original, name, cert.CertPEM, err)
		}
		return commitOutcomeUnknown(name, errors.Join(err, ctx.Err()))
	}
	if err != nil {
		s.cancelPending()
		return fmt.Errorf("sonicwall: imported %s and set it for web management, but the commit failed: %w", name, err)
	}
	if v, ok := findKey(out, "restart_required"); ok {
		state, known := restartStatus(v)
		if !known {
			return fmt.Errorf("sonicwall: committed %s, but the restart requirement could not be confirmed; check SonicOS before restarting or retrying", name)
		}
		// Web management can take the new certificate without the restart.
		if state != "" && !d.serves(ctx, cert.CertPEM) {
			return fmt.Errorf("sonicwall: committed %s, but SonicOS reports restart_required=%s; check SonicOS for the required procedure", name, state)
		}
	}
	// Only the name says that the certificate from an earlier run is this one.
	if reused && !d.serves(ctx, cert.CertPEM) {
		return fmt.Errorf("sonicwall: the firewall refused to import %s and has one of that name already, which is now committed, but web management doesn't serve this certificate: %w", name, errors.Join(certpush.ErrOutcomeUnknown, devmsg.Upload("sonicwall: import "+name, ierr)))
	}
	// Read the setting back where SonicOS returns it.
	if n, err := s.managementCert(ctx); err == nil && n != nil && n != name {
		return fmt.Errorf("sonicwall: committed %s, but web management still uses a different certificate", name)
	}
	return nil
}

// choose sets the management certificate. The import's answer doesn't say
// when the new name can be used, so a refusal for not knowing it (E_NO_MATCH
// or E_NOT_FOUND) is tried again for a short while; nothing was changed then.
func (s *session) choose(ctx context.Context, body any) error {
	until := time.Now().Add(s.d.cfg.settle / 2)
	for {
		_, err := s.json(ctx, http.MethodPut, "/api/sonicos/administration/global", body)
		if err == nil || !unknownName(err) || time.Now().After(until) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(s.d.cfg.settle / 60):
		}
	}
}

// unknownName tells whether SonicOS refused a value because nothing on the
// firewall matches it. Codes: https://www.sonicwall.com/support/knowledge-base/241224060101190
func unknownName(err error) bool {
	var a *answered
	return refused(err) && errors.As(err, &a) && len(a.codes) == 1 && (a.codes[0] == "E_NO_MATCH" || a.codes[0] == "E_NOT_FOUND")
}

// managementCert returns the name of the certificate web management uses,
// or nil when SonicOS doesn't return it.
func (s *session) managementCert(ctx context.Context) (any, error) {
	g, err := s.do(ctx, http.MethodGet, "/api/sonicos/administration/global", "", nil)
	if err != nil {
		return nil, err
	}
	if wm, ok := findKey(g, "web_management"); ok {
		if c, ok := findKey(wm, "certificate"); ok {
			if n, ok := findKey(c, "name"); ok {
				return n, nil
			}
		}
	}
	return nil, nil
}

// afterUnclearCommit checks the management certificate after a missing or
// ambiguous commit receipt. Read on the original session when the HTTP
// reply arrived, otherwise log in again when web management responds.
func (d *Device) afterUnclearCommit(ctx context.Context, original *session, name string, certPEM []byte, cause error) error {
	leaf, lerr := certpush.LeafFromPEM(certPEM)
	if lerr != nil {
		return fmt.Errorf("sonicwall: %w", lerr)
	}
	ctx, cancel := context.WithTimeout(ctx, d.cfg.settle)
	defer cancel()
	var last error
	for {
		s := original
		var err error
		if s == nil {
			s, err = d.login(ctx)
		}
		if err == nil {
			var n any
			n, err = s.managementCert(ctx)
			if s != original {
				s.logout()
			}
			switch {
			case err != nil:
				original = nil // retry with a new session if the original read failed
			case n == name:
				return nil
			case n != nil:
				err = devmsg.Own("web management still uses another certificate")
				if httpx.ConnectionDropped(cause) {
					// Preserve the known transport cause without waiting
					// again when the current setting is still different.
					return commitOutcomeUnknown(name, errors.Join(cause, err))
				}
				// An old setting is not a terminal result after an
				// unclear status. Allow the commit to settle.
			default:
				var c *x509.Certificate
				if c, err = certpush.Served(ctx, d.Address(), d.base.Hostname()); err == nil && c.Equal(leaf) {
					return nil
				}
				if err == nil {
					err = devmsg.Own("web management serves another certificate")
				}
			}
		}
		if last == nil || ctx.Err() == nil {
			last = err
		}
		select {
		case <-ctx.Done():
			return commitOutcomeUnknown(name, errors.Join(cause, last, ctx.Err()))
		case <-time.After(d.cfg.settle / 30):
		}
	}
}

// serves waits until web management serves this certificate, for as long as
// the web server gets to come back.
func (d *Device) serves(ctx context.Context, certPEM []byte) bool {
	leaf, err := certpush.LeafFromPEM(certPEM)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, d.cfg.settle)
	defer cancel()
	for {
		if c, err := certpush.Served(ctx, d.Address(), d.base.Hostname()); err == nil && c.Equal(leaf) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d.cfg.settle / 30):
		}
	}
}

// Keep the interruption inspectable without printing request or device text.
func commitOutcomeUnknown(name string, err error) error {
	return devmsg.Upload("sonicwall: imported "+name+" and set it for web management, but certpush can't tell whether the commit took effect", err)
}
