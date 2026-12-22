// Package sonicwall imports a certificate and key into a SonicWall firewall
// running SonicOS 7 through the SonicOS API and makes it the HTTPS
// management certificate.
//
// Every run imports a new certificate named <prefix>-<timestamp> as a
// PKCS#12 file (leaf, key and chain, so SonicOS also gets the intermediate
// CA certificates), points web management at it with PUT
// /api/sonicos/administration/global, and commits the pending configuration.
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
// Only one administrator can be in configuration mode at a time. If the GUI
// or another API client holds it, writes fail; Override (CERTPUSH_SONICWALL_
// OVERRIDE) logs the API in with override, which pre-empts that session.
//
// Documentation used:
//   - SonicOS 7 API Reference Guide (authentication with POST /api/sonicos/auth,
//     logout with DELETE /api/sonicos/auth, commit with POST
//     /api/sonicos/config/pending, the status response format, override):
//     https://assets-cms.sonicwall.com/technical-documentation/pdf/sonicos-7-0-0-0-api/sonicos-7-0-0-0-api.pdf
//   - Introduction to SonicOS API (enabling the API, one session at a time):
//     https://www.sonicwall.com/support/knowledge-base/kA1VN0000000FGr0AM
//   - Certificate import (PUT /api/sonicos/import/certificates/cert-key-pair/
//     name/{name}/password/{password} with the PKCS#12 file as multipart
//     form data), as given by SonicWall staff, and the per-model API
//     reference at https://sonicos-api.sonicwall.com:
//     https://community.sonicwall.com/technology-and-support/discussion/2426/import-certificate-via-sonicos-api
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
	Override   bool
	Insecure   bool
	HTTPClient *http.Client
	now        func() time.Time
	password   func() string
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_SONICWALL_URL", "CERTPUSH_SONICWALL_USERNAME", "CERTPUSH_SONICWALL_PASSWORD",
	"CERTPUSH_SONICWALL_NAME_PREFIX (optional, default certpush)", "CERTPUSH_SONICWALL_OVERRIDE (optional)",
	"CERTPUSH_SONICWALL_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_SONICWALL_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("sonicwall", "SONICWALL")
	c := Config{
		BaseURL:    r.Str("URL", true),
		Username:   r.Str("USERNAME", true),
		Password:   r.Str("PASSWORD", true),
		NamePrefix: r.Default("NAME_PREFIX", "certpush"),
		Override:   r.Bool("OVERRIDE", false),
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
	// The name goes into the URL path; SonicWall staff reported trouble
	// with names that need escaping.
	if !prefixRE.MatchString(cfg.NamePrefix) {
		return nil, fmt.Errorf("sonicwall: name prefix %q may only use letters, digits, '.', '_' and '-'", cfg.NamePrefix)
	}
	if cfg.now == nil {
		cfg.now = time.Now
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

// status is the SonicOS API answer:
// {"status":{"success":true,"info":[{"level":"info","code":"E_OK","message":"Success."}]}}.
type status struct {
	Status struct {
		Success bool `json:"success"`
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

// session is one logged-in API session.
type session struct {
	d      *Device
	client *http.Client
}

func (d *Device) newClient() *http.Client {
	base := d.cfg.HTTPClient
	if base == nil {
		base = httpx.Client(d.cfg.Insecure)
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
	if err != nil {
		if parsed && len(st.Status.Info) > 0 {
			var se *httpx.StatusError
			code := 0
			if errors.As(err, &se) {
				code = se.Code
			}
			return nil, fmt.Errorf("HTTP %d: %s", code, st)
		}
		return nil, err
	}
	if !parsed || !st.Status.Success {
		msg := st.String()
		if msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		return nil, fmt.Errorf("SonicOS reported failure: %s", msg)
	}
	var raw map[string]any
	_ = json.Unmarshal(data, &raw)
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
	if _, err := s.json(ctx, http.MethodPost, "/api/sonicos/auth", map[string]bool{"override": d.cfg.Override}); err != nil {
		return nil, fmt.Errorf("log in: %w", err)
	}
	return s, nil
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

// Install imports the certificate under a new name, makes it the web
// management certificate and commits.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return errors.New("sonicwall: a private key is required")
	}
	pass := d.cfg.password()
	p12, err := encodePKCS12(cert.KeyPEM, cert.FullChain(), pass)
	if err != nil {
		return fmt.Errorf("sonicwall: build PKCS#12: %w", err)
	}
	name := d.cfg.NamePrefix + "-" + httpx.Stamp(d.cfg.now())

	s, err := d.login(ctx)
	if err != nil {
		return fmt.Errorf("sonicwall: %w", err)
	}
	defer s.logout()

	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s.p12"`, name))
	h.Set("Content-Type", "application/octet-stream")
	part, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	_, _ = part.Write(p12)
	if err := mw.Close(); err != nil {
		return err
	}
	importPath := "/api/sonicos/import/certificates/cert-key-pair/name/" + url.PathEscape(name) + "/password/" + url.PathEscape(pass)
	if _, err := s.do(ctx, http.MethodPut, importPath, mw.FormDataContentType(), form.Bytes()); err != nil {
		return fmt.Errorf("sonicwall: import %s: %w", name, err)
	}

	body := map[string]any{"administration": map[string]any{"web_management": map[string]any{
		"certificate": map[string]string{"name": name}}}}
	if _, err := s.json(ctx, http.MethodPut, "/api/sonicos/administration/global", body); err != nil {
		s.cancelPending()
		return fmt.Errorf("sonicwall: imported %s but could not set it for web management: %w", name, err)
	}
	out, err := s.do(ctx, http.MethodPost, "/api/sonicos/config/pending", "", nil)
	if err != nil {
		s.cancelPending()
		return fmt.Errorf("sonicwall: imported %s and set it for web management, but the commit failed: %w", name, err)
	}
	if v, ok := findKey(out, "restart_required"); ok {
		if r, _ := v.(string); r != "" && !strings.EqualFold(r, "NONE") {
			return fmt.Errorf("sonicwall: committed %s, but SonicOS reports restart_required=%s; restart the firewall to serve it", name, r)
		}
	}
	// Read the setting back where SonicOS returns it.
	g, err := s.do(ctx, http.MethodGet, "/api/sonicos/administration/global", "", nil)
	if err == nil {
		if wm, ok := findKey(g, "web_management"); ok {
			if c, ok := findKey(wm, "certificate"); ok {
				if n, ok := findKey(c, "name"); ok && n != name {
					return fmt.Errorf("sonicwall: committed, but web management still uses %v instead of %s", n, name)
				}
			}
		}
	}
	return nil
}
