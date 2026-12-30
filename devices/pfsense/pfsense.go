// Package pfsense installs a certificate on pfSense through the community
// REST API package (pfSense-pkg-RESTAPI, v2 API), which must be installed
// first: pfSense itself has no official REST API.
//
// The certificate is matched by its description. The first run creates it;
// later runs update it in place. Then the web configurator is pointed at it.
package pfsense

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
)

// Config holds the settings for one pfSense firewall.
type Config struct {
	// BaseURL is the web configurator address, for example https://fw01.example.com.
	BaseURL string
	// APIKey is a key created under System > REST API > Keys.
	APIKey string
	// Description identifies the certificate. Default "certpush".
	Description string
	// WebGUI points the web configurator at the certificate. ConfigFromEnv
	// defaults it to true; callers of New must set it, since false leaves the
	// web configurator on its old certificate.
	WebGUI     bool
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_PFSENSE_URL", "CERTPUSH_PFSENSE_API_KEY",
	"CERTPUSH_PFSENSE_DESCRIPTION (optional, default certpush)", "CERTPUSH_PFSENSE_WEBGUI (optional, default true)",
	"CERTPUSH_PFSENSE_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_PFSENSE_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("pfsense", "PFSENSE")
	c := Config{
		BaseURL:     r.Str("URL", true),
		APIKey:      r.Str("API_KEY", true),
		Description: r.Default("DESCRIPTION", "certpush"),
		WebGUI:      r.Bool("WEBGUI", true),
		Insecure:    r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a pfSense firewall.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
	settle time.Duration // how long a restart of the web GUI may take
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a pfSense device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("pfsense", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Description == "" {
		cfg.Description = "certpush"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	} else {
		// A caller's own client gets the same rule on redirects.
		client = httpx.SameHostRedirects(client)
	}
	return &Device{cfg: cfg, base: u, client: client, settle: 2 * time.Minute}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "pfsense" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

type certObj struct {
	ID    int    `json:"id"`
	RefID string `json:"refid"`
	Descr string `json:"descr"`
}

// api keeps the firewall's own text out of errors, since an answer can
// repeat what was sent, and errors end up in logs. What stays is the HTTP
// status; the firewall's log has the rest.
func (d *Device) api(ctx context.Context, method, path string, body any, out any) error {
	err := httpx.JSON(ctx, d.client, method, d.base.String()+path, map[string]string{"X-API-Key": d.cfg.APIKey}, body, out)
	var st *httpx.StatusError
	if errors.As(err, &st) {
		return &httpx.StatusError{Code: st.Code}
	}
	return err
}

// Install creates or updates the certificate and selects it for the web GUI.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("pfsense: a private key is required")
	}
	// The certificate is replaced in place, so a pair that doesn't fit must
	// not reach the firewall.
	if _, err := tls.X509KeyPair(cert.FullChain(), cert.KeyPEM); err != nil {
		return fmt.Errorf("pfsense: the private key does not match the certificate, or one of them can't be read: %w", err)
	}
	var list struct {
		Data []certObj `json:"data"`
	}
	if err := d.api(ctx, http.MethodGet, "/api/v2/system/certificates?limit=0", nil, &list); err != nil {
		return fmt.Errorf("pfsense: list certificates (is pfSense-pkg-RESTAPI installed?): %w", err)
	}
	body := map[string]any{"descr": d.cfg.Description, "crt": string(cert.FullChain()), "prv": string(cert.KeyPEM)}
	method := http.MethodPost
	var expectedRef string
	for _, c := range list.Data {
		if c.Descr == d.cfg.Description {
			method = http.MethodPatch
			expectedRef = c.RefID
			if d.cfg.WebGUI && expectedRef == "" {
				return fmt.Errorf("pfsense: the listed certificate has no refid; cannot confirm which certificate to bind")
			}
			body["id"] = c.ID
			break
		}
	}
	saved, err := d.saveCertificate(ctx, method, body, expectedRef)
	if err != nil {
		return err
	}
	if !d.cfg.WebGUI {
		return nil
	}
	if err := d.api(ctx, http.MethodPatch, "/api/v2/system/webgui/settings", map[string]string{"sslcertref": saved.RefID}, nil); err != nil {
		err = devmsg.Upload("pfsense: select certificate for the web GUI", err)
		// The setting restarts the web server that is answering, so its
		// answer can get lost.
		if ctx.Err() == nil && guiBindingUnconfirmed(err) {
			return served.Within(ctx, d.settle, d.base, cert.FullChain(), err)
		}
		return err
	}
	return nil
}

// saveCertificate is separate from api: certificate writes carry key
// material and cannot be replayed or treated as refused just because their
// acknowledgment was lost. The normal list and GUI paths are unchanged.
func (d *Device) saveCertificate(ctx context.Context, method string, body map[string]any, expectedRef string) (certObj, error) {
	const step = "pfsense: save certificate"
	var saved certObj
	data, err := json.Marshal(body)
	if err != nil {
		return certObj{}, devmsg.Own(step + ": could not encode certificate request")
	}
	req, err := http.NewRequestWithContext(ctx, method, d.base.String()+"/api/v2/system/certificate", bytes.NewReader(data))
	if err != nil {
		return certObj{}, devmsg.Own(step + ": could not prepare certificate request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-Key", d.cfg.APIKey)
	if err := ctx.Err(); err != nil {
		return certObj{}, devmsg.Upload(step, err)
	}
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	unknown := func(reason error) (certObj, error) {
		// A caller-supplied transport may have buffered a response as the
		// context was cancelled. Keep cancellation alongside the actual
		// reason an otherwise-uncertain acknowledgment cannot be trusted.
		if cause := ctx.Err(); cause != nil && !errors.Is(reason, cause) {
			reason = fmt.Errorf("%w: %w", reason, cause)
		}
		return certObj{}, devmsg.Wrap(step+" was not confirmed; inspect the certificate entries before retrying", fmt.Errorf("%w: %w", certpush.ErrOutcomeUnknown, reason))
	}
	resp, err := client.Do(req)
	if err != nil {
		return unknown(safeSaveFailure(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode >= 500 {
			return unknown(status)
		}
		return certObj{}, devmsg.Upload(step, status)
	}
	// Detect an oversized answer, rather than decoding a possibly valid
	// prefix of an answer silently truncated at the common API limit.
	const maxReply = 8 << 20
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return unknown(safeSaveFailure(err))
	}
	if len(reply) > maxReply {
		return unknown(devmsg.Own("certificate save answer exceeded the size limit"))
	}
	// The documented envelope's optional code represents HTTP status:
	// https://pfrest.org/php-docs/classes/RESTAPI-Core-Response.html#property_code
	// A non-success code inside a successful HTTP response is ambiguous,
	// not a definite HTTP refusal.
	if !json.Valid(reply) {
		return unknown(devmsg.Own("invalid certificate save answer"))
	}
	envelope, ok := uniqueSaveFields(reply, "data", "code")
	if !ok {
		return unknown(devmsg.Own("invalid or ambiguous certificate save answer"))
	}
	if raw, present := envelope["code"]; present {
		var code int
		if json.Unmarshal(raw, &code) != nil || code < 200 || code >= 300 {
			return unknown(devmsg.Own("certificate save answer had an invalid or conflicting status code"))
		}
	}
	if raw, present := envelope["data"]; present {
		// A duplicate data member can merge different objects, and
		// duplicates within an object can silently replace a value (or
		// leave an earlier value unchanged when the later value is null).
		// Only the significant reference field needs to be unique.
		if _, ok := uniqueSaveFields(raw, "refid"); !ok || json.Unmarshal(raw, &saved) != nil {
			return unknown(devmsg.Own("invalid or ambiguous certificate save data"))
		}
	}
	if saved.RefID == "" {
		return unknown(devmsg.Own("answer had no refid"))
	}
	// The numeric position can change between the list and the update.
	// Certificate refid is the immutable UIDField, unlike the position:
	// https://pfrest.org/php-docs/classes/RESTAPI-Models-Certificate.html#property_refid
	// https://pfrest.org/php-docs/classes/RESTAPI-Fields-UIDField.html
	// A mismatch can mean the certificate write already hit another entry.
	if method == http.MethodPatch && expectedRef != "" && saved.RefID != expectedRef {
		return unknown(devmsg.Own("the update returned a different certificate reference"))
	}
	return saved, nil
}

// uniqueSaveFields returns the selected immediate object members only if
// they occur at most once. Match the aliases encoding/json accepts when
// decoding into structs (including case-folded and escaped field names),
// without imposing restrictions on unrelated or nested fields. The caller
// has already validated the complete JSON document.
func uniqueSaveFields(data []byte, names ...string) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	found := make(map[string]json.RawMessage)
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		for _, name := range names {
			if strings.EqualFold(key, name) {
				if _, duplicate := found[name]; duplicate {
					return nil, false
				}
				found[name] = value
				break
			}
		}
	}
	_, err = dec.Token()
	return found, err == nil
}

// Transport and parser errors can incorporate raw request URLs or device
// text. Preserve only known safe causes, without wrapping the raw error.
func safeSaveFailure(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, os.ErrDeadlineExceeded):
		return os.ErrDeadlineExceeded
	case errors.Is(err, io.ErrUnexpectedEOF):
		return io.ErrUnexpectedEOF
	case httpx.ConnectionDropped(err):
		return io.EOF
	default:
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return context.DeadlineExceeded
		}
		return devmsg.Own("certificate save response was interrupted")
	}
}

// The final settings write can outlive its response when the GUI restarts.
// A definite HTTP refusal or cancellation is not an interrupted reply.
func guiBindingUnconfirmed(err error) bool {
	var status *httpx.StatusError
	var trust *tls.CertificateVerificationError
	if errors.As(err, &status) || errors.As(err, &trust) || errors.Is(err, context.Canceled) {
		return false
	}
	var ne net.Error
	return httpx.ConnectionDropped(err) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}
