// Package omv installs a certificate on openmediavault (OMV 7 and 8)
// through the JSON-RPC API its web interface uses (/rpc.php):
//
//  1. Session.login, as an administrator;
//  2. Config.isDirty, with {} as its parameters: certpush stops unless it
//     answers false, because changes waiting to be applied would go live
//     with the apply below (unless ApplyPending is set). The answer is a
//     snapshot, not a lock, so runs and manual edits on one server should
//     not overlap;
//  3. CertificateMgmt.set with a new object: each run adds the certificate
//     afresh, with the comment "certpush";
//  4. WebGui.setSettings: HTTPS on, with the new certificate, other
//     settings kept;
//  5. Config.applyChanges, which writes the files and restarts nginx;
//  6. CertificateMgmt.delete for the older "certpush" certificates, then
//     Config.applyChanges again (best effort: one that another service
//     still uses stays);
//  7. Session.logout.
//
// Updating a certificate in place isn't enough: openmediavault rewrites the
// file but restarts nginx only when the web interface's settings change (seen
// on openmediavault 8.9 in CI), so nginx kept serving the old certificate.
//
// The method names and parameters come from openmediavault's own RPC data
// models (rpc.certificatemgmt.set, rpc.webgui.setsettings,
// rpc.config.applychanges) and the Config service's isDirty method. certpush's code is its own.
package omv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
)

// newUUID is openmediavault's OMV_CONFIGOBJECT_NEW_UUID: an object set with
// it is added rather than updated.
const newUUID = "fa4b1c66-ef79-11e5-87a0-0002b3a176b4"

// Config holds the settings for one openmediavault server.
type Config struct {
	// BaseURL is the web interface, for example https://nas.example.com or
	// http://192.168.1.10.
	BaseURL string
	// Username and Password are an administrator login (admin by default
	// on openmediavault). Sign-ins that need a second factor aren't
	// supported.
	Username string
	Password string
	// Comment marks the certificate certpush manages; default "certpush".
	Comment string
	// HTTPSAddr is where OMV's own web interface serves HTTPS, for
	// verification and for confirming an apply whose answer was cut; default
	// the BaseURL host and the web interface's HTTPS port. It must reach
	// OMV's own TLS listener, directly or through a port forward or TCP
	// passthrough, never a proxy that terminates TLS itself, which could
	// serve the same certificate while OMV failed to reload.
	HTTPSAddr string
	// ApplyPending goes on when configuration changes are already waiting
	// to be applied. openmediavault applies every pending change at once,
	// so those changes, someone else's included, then go live too.
	ApplyPending bool
	Insecure     bool
	HTTPClient   *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_OMV_URL", "CERTPUSH_OMV_USERNAME", "CERTPUSH_OMV_PASSWORD",
	"CERTPUSH_OMV_COMMENT (optional, default certpush)", "CERTPUSH_OMV_HTTPS_ADDR (optional)",
	"CERTPUSH_OMV_APPLY_PENDING (optional)", "CERTPUSH_OMV_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_OMV_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("omv", "OMV")
	c := Config{
		BaseURL:      r.Str("URL", true),
		Username:     r.Str("USERNAME", true),
		Password:     r.Str("PASSWORD", true),
		Comment:      r.Default("COMMENT", "certpush"),
		HTTPSAddr:    r.Str("HTTPS_ADDR", false),
		ApplyPending: r.Bool("APPLY_PENDING", false),
		Insecure:     r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is an openmediavault server.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
	// sslPort is the web interface's HTTPS port, learned on install.
	sslPort int
	settle  time.Duration // wait for the web interface after a lost apply reply
}

var _ certpush.Uploader = (*Device)(nil)

// New returns an openmediavault device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("omv", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("omv: username and password are required")
	}
	if cfg.Comment == "" {
		cfg.Comment = "certpush"
	}
	c := cfg.HTTPClient
	if c == nil {
		c = httpx.Client(cfg.Insecure)
	} else {
		c = httpx.SameHostRedirects(c)
	}
	return &Device{cfg: cfg, base: u, client: c, settle: 30 * time.Second}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "omv" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	port := 443
	if d.sslPort > 0 {
		port = d.sslPort
	}
	return net.JoinHostPort(d.base.Hostname(), strconv.Itoa(port))
}

// rpcError is the error part of an /rpc.php answer.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// callError is an RPC error that came with a non-2xx status. It keeps the
// status and the RPC code; SafeError leaves the device's message out.
type callError struct {
	op   string
	code int
	msg  string
	err  *httpx.StatusError
}

func (e *callError) SafeError() string {
	return fmt.Sprintf("%s: HTTP %d (RPC code %d)", e.op, e.err.Code, e.code)
}
func (e *callError) Error() string {
	return fmt.Sprintf("%s: HTTP %d (RPC code %d): %s", e.op, e.err.Code, e.code, e.msg)
}
func (e *callError) Unwrap() error   { return e.err }
func (e *callError) HTTPStatus() int { return e.err.Code }

type session struct {
	d      *Device
	client *http.Client
}

func (s *session) call(ctx context.Context, service, method string, params, out any) error {
	body := map[string]any{"service": service, "method": method, "params": params, "options": nil}
	var ans struct {
		Response json.RawMessage `json:"response"`
		Error    *rpcError       `json:"error"`
	}
	apply := service == "Config" && method == "applyChanges"
	client := s.client
	if apply {
		noRedirect := *client
		noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &noRedirect
	}
	err := httpx.JSON(ctx, client, http.MethodPost, s.d.base.String()+"/rpc.php", nil, body, &ans)
	var se *httpx.StatusError
	if errors.As(err, &se) {
		// Errors come as JSON with a non-2xx status.
		if json.Unmarshal([]byte(se.Body), &ans) == nil && ans.Error != nil {
			return &callError{op: service + "." + method, code: ans.Error.Code, msg: devmsg.Short(ans.Error.Message), err: se}
		}
		if apply && se.Code >= 500 {
			return errors.Join(certpush.ErrOutcomeUnknown, se)
		}
		return fmt.Errorf("%s.%s: HTTP %d", service, method, se.Code)
	}
	if err != nil {
		if apply {
			return errors.Join(certpush.ErrOutcomeUnknown, err)
		}
		return fmt.Errorf("%s.%s: %w", service, method, err)
	}
	if ans.Error != nil {
		return devmsg.Said(service+"."+method, ans.Error.Message)
	}
	// JSON null is a present response; a missing response is not an acknowledgment.
	if apply && len(ans.Response) == 0 {
		return certpush.ErrOutcomeUnknown
	}
	if out != nil && len(ans.Response) > 0 {
		if err := json.Unmarshal(ans.Response, out); err != nil {
			return fmt.Errorf("%s.%s: unexpected answer: %w", service, method, err)
		}
	}
	return nil
}

// checkNothingPending stops the install unless Config.isDirty answers
// false. Its parameters are an empty object: openmediavault 7 and later
// refuse null there. Only a JSON false lets the install go on; true, null,
// a missing answer or anything else stops it, since the apply would
// otherwise make changes live that nobody asked certpush to apply.
//
// The answer is a snapshot, not a lock: a change someone makes between
// this check and the apply still goes live with the certificate, so runs
// and manual edits on one server should not overlap.
func (s *session) checkNothingPending(ctx context.Context) error {
	var dirty json.RawMessage
	if err := s.call(ctx, "Config", "isDirty", map[string]any{}, &dirty); err != nil {
		return fmt.Errorf("omv: check for pending changes: %w", err)
	}
	switch string(bytes.TrimSpace(dirty)) {
	case "false":
		return nil
	case "true":
		return fmt.Errorf("omv: configuration changes are waiting to be applied, and applying the certificate would make them live too; apply or revert them in the web interface first (they may also be left from an earlier certpush run that stopped before applying), or set CERTPUSH_OMV_APPLY_PENDING=true")
	}
	return fmt.Errorf("omv: Config.isDirty didn't answer true or false, so certpush can't tell whether changes are waiting to be applied; check the web interface for pending changes, or set CERTPUSH_OMV_APPLY_PENDING=true to apply them with the certificate")
}

type webGUI struct {
	Port              int    `json:"port"`
	EnableSSL         bool   `json:"enablessl"`
	SSLPort           int    `json:"sslport"`
	ForceSSLOnly      bool   `json:"forcesslonly"`
	SSLCertificateRef string `json:"sslcertificateref"`
	Timeout           int    `json:"timeout"`
}

// Install implements certpush.Uploader.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("omv: a private key is required")
	}
	jar, _ := cookiejar.New(nil)
	c := *d.client
	c.Jar = jar
	s := &session{d: d, client: &c}

	var login struct {
		Status string `json:"status"`
	}
	if err := s.call(ctx, "Session", "login", map[string]string{"username": d.cfg.Username, "password": d.cfg.Password}, &login); err != nil {
		return fmt.Errorf("omv: sign in as %s: %w", d.cfg.Username, err)
	}
	if login.Status == "challengeRequired" {
		return fmt.Errorf("omv: %s signs in with a second factor; use an administrator without one for certpush", d.cfg.Username)
	}
	defer func() {
		// Cleanup must replace neither the caller's result nor its
		// cancellation with an unbounded logout wait.
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.call(cleanup, "Session", "logout", nil, nil)
	}()

	var gui webGUI
	if err := s.call(ctx, "WebGui", "getSettings", nil, &gui); err != nil {
		return fmt.Errorf("omv: %w", err)
	}
	var list struct {
		Data []struct {
			UUID    string `json:"uuid"`
			Comment string `json:"comment"`
		} `json:"data"`
	}
	if err := s.call(ctx, "CertificateMgmt", "getList", map[string]any{"start": 0, "limit": nil}, &list); err != nil {
		return fmt.Errorf("omv: %w", err)
	}
	if !d.cfg.ApplyPending {
		if err := s.checkNothingPending(ctx); err != nil {
			return err
		}
	}
	response, err := s.stage(ctx, "CertificateMgmt", "set", map[string]string{
		"uuid":        newUUID,
		"certificate": string(cert.FullChain()),
		"privatekey":  string(cert.KeyPEM),
		"comment":     d.cfg.Comment,
	})
	if err != nil {
		// stage returns only fixed diagnostic text and sanitized causes.
		return fmt.Errorf("omv: %w", err)
	}
	uuid, err := stagedUUID(ctx, response)
	if err != nil {
		return fmt.Errorf("omv: %w", err)
	}
	gui.EnableSSL = true
	gui.SSLCertificateRef = uuid
	if gui.SSLPort == 0 {
		gui.SSLPort = 443
	}
	if _, err := s.stage(ctx, "WebGui", "setSettings", gui); err != nil {
		return fmt.Errorf("omv: use the certificate for the web interface: %w", err)
	}
	d.sslPort = gui.SSLPort
	apply := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.call(ctx, "Config", "applyChanges", map[string]any{"modules": []string{}, "force": false}, nil)
	}
	var older []string
	for _, o := range list.Data {
		if o.Comment == d.cfg.Comment && o.UUID != "" && o.UUID != uuid {
			older = append(older, o.UUID)
		}
	}
	if err := apply(); err != nil {
		if !errors.Is(err, certpush.ErrOutcomeUnknown) {
			return fmt.Errorf("omv: apply the changes: %w", err)
		}
		// Restarting nginx may cut the reply. A matching listener and
		// clean, matching config are required even on the first install.
		if !d.confirmApply(ctx, s, gui, cert.CertPEM, err) {
			return devmsg.Upload("omv: apply the changes; verify the web certificate and settings before retrying", errors.Join(err, ctx.Err()))
		}
	}
	// Remove the certificates earlier runs added. One that another service
	// still uses is refused by openmediavault and stays.
	removed := false
	for _, old := range older {
		if s.call(ctx, "CertificateMgmt", "delete", map[string]string{"uuid": old}, nil) == nil {
			removed = true
		}
	}
	if removed {
		if err := apply(); err != nil && !httpx.ConnectionDropped(err) {
			return fmt.Errorf("omv: apply the changes: %w", err)
		}
	}
	return nil
}

// confirmApply confirms an interrupted apply and permits best-effort cleanup.
// A failed read, unexpected
// certificate, newer selection or pending change all leave the old entries
// where they are. Config.isDirty is a snapshot, not a lock.
func (d *Device) confirmApply(ctx context.Context, s *session, want webGUI, leaf []byte, dropped error) bool {
	if ctx.Err() != nil {
		return false
	}
	// Probe where the web interface serves HTTPS: the configured address
	// when set, since a port forward or a container mapping can hide the
	// port OMV reports, and the base host with that port otherwise.
	host := d.cfg.HTTPSAddr
	if host == "" {
		host = net.JoinHostPort(d.base.Hostname(), strconv.Itoa(want.SSLPort))
	}
	base := &url.URL{Scheme: "https", Host: host}
	if err := served.Within(ctx, d.settle, base, leaf, dropped); err != nil {
		return false
	}
	probe, cancel := context.WithTimeout(ctx, d.settle)
	defer cancel()
	var now webGUI
	if err := s.call(probe, "WebGui", "getSettings", nil, &now); err != nil ||
		!now.EnableSSL || now.SSLCertificateRef != want.SSLCertificateRef || now.SSLPort != want.SSLPort {
		return false
	}
	// Even with ApplyPending, the first apply was the requested operation.
	// Do not use the optional cleanup apply to flush newly staged changes.
	return s.checkNothingPending(probe) == nil && ctx.Err() == nil
}
