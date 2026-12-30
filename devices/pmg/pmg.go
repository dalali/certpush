// Package pmg installs a custom certificate on Proxmox Mail Gateway through
// its API: it signs in for a ticket (PMG has no API tokens), then uploads the
// certificate chain and key with
// POST /api2/json/nodes/{node}/certificates/custom/{type}, where type is
// "api" (the web interface, pmgproxy) and, when asked, "smtp" (Postfix's TLS
// certificate), with restart=1 so the services load it.
//
// PMG also has its own ACME client; use this provider when the certificate
// comes from elsewhere, for example a central lego run.
package pmg

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one Proxmox Mail Gateway node.
type Config struct {
	// BaseURL is the web interface, for example https://pmg.example.com:8006.
	BaseURL string
	// Username is a PMG user with the admin role, with its realm, for
	// example root@pam. Password is its password.
	Username string
	Password string
	// Node is the node name; empty means the first node PMG lists.
	Node string
	// Types are the certificate types to set: "api", "smtp" or both.
	// Default api.
	Types      []string
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_PMG_URL", "CERTPUSH_PMG_USERNAME (with realm, e.g. root@pam)", "CERTPUSH_PMG_PASSWORD",
	"CERTPUSH_PMG_NODE (optional, default the first node)", "CERTPUSH_PMG_TYPES (optional: api, smtp or api,smtp; default api)",
	"CERTPUSH_PMG_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_PMG_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("pmg", "PMG")
	c := Config{
		BaseURL:  r.Str("URL", true),
		Username: r.Str("USERNAME", true),
		Password: r.Str("PASSWORD", true),
		Node:     r.Str("NODE", false),
		Insecure: r.Bool("INSECURE", false),
	}
	for _, t := range strings.Split(r.Default("TYPES", "api"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			c.Types = append(c.Types, t)
		}
	}
	return c, r.Err()
}

// Device is a Proxmox Mail Gateway node.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a Proxmox Mail Gateway device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("pmg", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if err := httpx.RequireHTTPS("pmg", u); err != nil {
		return nil, err
	}
	if u.Port() == "" {
		u.Host += ":8006"
	}
	if len(cfg.Types) == 0 {
		cfg.Types = []string{"api"}
	}
	seen := map[string]bool{}
	for _, t := range cfg.Types {
		if t != "api" && t != "smtp" {
			return nil, fmt.Errorf("pmg: certificate type must be api or smtp, not %q", t)
		}
		if seen[t] {
			return nil, fmt.Errorf("pmg: certificate type %s given twice", t)
		}
		seen[t] = true
	}
	if !strings.Contains(cfg.Username, "@") {
		return nil, fmt.Errorf("pmg: username %q needs its realm, for example root@pam", cfg.Username)
	}
	c := cfg.HTTPClient
	if c == nil {
		c = httpx.Client(cfg.Insecure)
	} else {
		c = httpx.SameHostRedirects(c)
	}
	return &Device{cfg: cfg, base: u, client: c}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "pmg" }

// Address implements certpush.Device: the web interface, which serves the
// api certificate.
func (d *Device) Address() string { return d.base.Host }

type session struct{ ticket, csrf string }

// errorText turns a PMG error answer into a short message.
func errorText(resp *http.Response, data []byte) string {
	var e struct {
		Errors  map[string]string `json:"errors"`
		Message string            `json:"message"`
	}
	_ = json.Unmarshal(data, &e)
	switch body := strings.TrimSpace(string(data)); {
	case len(e.Errors) > 0:
		return fmt.Sprint(e.Errors)
	case e.Message != "":
		return resp.Status + ": " + strings.TrimSpace(e.Message)
	case body != "" && !strings.HasPrefix(body, "{") && len(body) < 300:
		return resp.Status + ": " + body
	}
	return resp.Status
}

// form posts form to path (under /api2/json) with the session, if any, and
// decodes the answer's data field into out.
func (d *Device) form(ctx context.Context, method, path string, form url.Values, s *session, out any) error {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, d.base.String()+"/api2/json"+path, body)
	if err != nil {
		return err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if s != nil {
		req.AddCookie(&http.Cookie{Name: "PMGAuthCookie", Value: s.ticket})
		if method != http.MethodGet {
			req.Header.Set("CSRFPreventionToken", s.csrf)
		}
	}
	// Uploads are the only calls that don't decode a data payload. They
	// must not replay the POST through a redirect.
	upload := out == nil
	client := d.client
	if upload {
		if err := ctx.Err(); err != nil {
			return err
		}
		noRedirect := *client
		noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &noRedirect
	}
	unconfirmed := func(err error) error {
		if upload {
			return errors.Join(err, certpush.ErrOutcomeUnknown)
		}
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return unconfirmed(err)
	}
	defer resp.Body.Close()
	const maxReply = 1 << 20
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if readErr != nil || len(data) > maxReply {
			data = nil // only the actual HTTP status is known
		}
		status := &httpx.StatusError{Code: resp.StatusCode, Body: errorText(resp, data)}
		// A server error can happen after the certificate was written.
		if resp.StatusCode >= 500 {
			return unconfirmed(status)
		}
		return status
	}
	if readErr != nil {
		return unconfirmed(readErr)
	}
	if len(data) > maxReply {
		return unconfirmed(errors.New("response exceeded size limit"))
	}
	if out != nil {
		var env struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(data, &env); err != nil {
			return fmt.Errorf("unexpected answer: %w", err)
		}
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("unexpected answer: %w", err)
		}
	}
	return nil
}

func (d *Device) login(ctx context.Context) (*session, error) {
	var t struct {
		Ticket string `json:"ticket"`
		CSRF   string `json:"CSRFPreventionToken"`
	}
	f := url.Values{"username": {d.cfg.Username}, "password": {d.cfg.Password}}
	if err := d.form(ctx, http.MethodPost, "/access/ticket", f, nil, &t); err != nil {
		return nil, fmt.Errorf("pmg: sign in as %s: %w", d.cfg.Username, err)
	}
	if t.Ticket == "" || t.CSRF == "" {
		return nil, fmt.Errorf("pmg: sign in as %s: no ticket in the answer", d.cfg.Username)
	}
	return &session{t.Ticket, t.CSRF}, nil
}

func (d *Device) node(ctx context.Context, s *session) (string, error) {
	if d.cfg.Node != "" {
		return d.cfg.Node, nil
	}
	var nodes []struct {
		Node string `json:"node"`
	}
	if err := d.form(ctx, http.MethodGet, "/nodes", nil, s, &nodes); err != nil {
		return "", fmt.Errorf("pmg: list nodes: %w", err)
	}
	if len(nodes) == 0 || nodes[0].Node == "" {
		return "", fmt.Errorf("pmg: PMG listed no nodes; set CERTPUSH_PMG_NODE")
	}
	return nodes[0].Node, nil
}

// Install implements certpush.Uploader. The smtp certificate goes first and
// the api one last, because restarting pmgproxy can drop the connection.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("pmg: a private key is required")
	}
	// Validate the leaf, not the combined chain: a separate intermediate
	// must not substitute for a missing leaf.
	if _, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM); err != nil {
		return fmt.Errorf("pmg: a matching PEM certificate and private key are required")
	}
	s, err := d.login(ctx)
	if err != nil {
		return err
	}
	node, err := d.node(ctx, s)
	if err != nil {
		return err
	}
	var order []string
	for _, t := range []string{"smtp", "api"} {
		for _, want := range d.cfg.Types {
			if want == t {
				order = append(order, t)
			}
		}
	}
	for _, t := range order {
		f := url.Values{
			"certificates": {string(cert.FullChain())},
			"key":          {string(cert.KeyPEM)},
			"force":        {"1"},
			"restart":      {"1"},
		}
		err := d.form(ctx, http.MethodPost, "/nodes/"+url.PathEscape(node)+"/certificates/custom/"+t, f, s, nil)
		if err != nil {
			op := "pmg: set the " + t + " certificate"
			if errors.Is(err, certpush.ErrOutcomeUnknown) {
				op += "; the reply did not confirm the change, check the certificate before retrying"
			}
			return devmsg.Upload(op, err)
		}
	}
	return nil
}
