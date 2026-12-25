// Package npm installs a certificate on Nginx Proxy Manager through its API:
// it signs in, uploads the certificate, key and intermediates to a custom
// ("other") certificate named certpush (creating it on the first run), then
// has NPM rewrite the nginx configuration of a host that uses it, because
// NPM writes uploaded files without reloading nginx.
//
// On the first run, select the certpush certificate for your proxy hosts
// (or streams) once in NPM (SSL tab); later runs update it in place.
package npm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one Nginx Proxy Manager.
type Config struct {
	// BaseURL is the admin interface, for example http://npm.lan:81.
	BaseURL string
	// Email and Password are an NPM user that may manage certificates and
	// hosts (two-factor sign-in isn't supported).
	Email    string
	Password string
	// Name is the custom certificate's name in NPM. Default "certpush".
	Name string
	// HTTPSAddr is where a host using the certificate is served, for
	// verification; default the BaseURL host on 443.
	HTTPSAddr  string
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_NPM_URL", "CERTPUSH_NPM_EMAIL", "CERTPUSH_NPM_PASSWORD",
	"CERTPUSH_NPM_NAME (optional, default certpush)", "CERTPUSH_NPM_HTTPS_ADDR (optional, host:port of a site using it)",
	"CERTPUSH_NPM_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_NPM_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("npm", "NPM")
	c := Config{
		BaseURL:   r.Str("URL", true),
		Email:     r.Str("EMAIL", true),
		Password:  r.Str("PASSWORD", true),
		Name:      r.Default("NAME", "certpush"),
		HTTPSAddr: r.Str("HTTPS_ADDR", false),
		Insecure:  r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is an Nginx Proxy Manager.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
	// Created is true when the last Install created the certificate, which
	// still has to be selected for hosts in NPM once.
	Created bool
	// Unused is true when no host used the certificate at the last Install.
	Unused bool
}

var _ certpush.Uploader = (*Device)(nil)

// New returns an Nginx Proxy Manager device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("npm", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Email == "" || cfg.Password == "" {
		return nil, fmt.Errorf("npm: email and password are required")
	}
	if cfg.Name == "" {
		cfg.Name = "certpush"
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
func (d *Device) Name() string { return "npm" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	return net.JoinHostPort(d.base.Hostname(), "443")
}

// Note says what is left to do after a first run.
func (d *Device) Note() string {
	if d.Created || d.Unused {
		return "npm: no host uses the " + d.cfg.Name + " certificate yet: select it once on your proxy hosts' SSL tab in Nginx Proxy Manager; later runs update it in place"
	}
	return ""
}

func (d *Device) api(ctx context.Context, token, method, path string, body, out any) error {
	h := map[string]string{}
	if token != "" {
		h["Authorization"] = "Bearer " + token
	}
	return httpx.JSON(ctx, d.client, method, d.base.String()+"/api"+path, h, body, out)
}

// hostKinds are the NPM host lists that can use a certificate. Streams can
// have one since NPM 2.12: NPM's published API schema (MIT, v2.12.6),
// backend/schema/paths/nginx/streams/streamID/put.json and
// backend/schema/components/stream-object.json, documents certificate_id on
// a stream and on PUT /nginx/streams/{id}, like the hosts. Whether saving a
// stream reloads nginx on a real NPM is not confirmed yet, so the streams
// are read defensively: an NPM without the list (HTTP 404) or whose streams
// carry no certificate is simply skipped. A 404 for a host list is an error.
var hostKinds = []string{"proxy-hosts", "redirection-hosts", "dead-hosts", "streams"}

// Install uploads the certificate and reloads nginx through a host using it.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("npm: a private key is required")
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := d.api(ctx, "", http.MethodPost, "/tokens", map[string]string{"identity": d.cfg.Email, "secret": d.cfg.Password}, &tok); err != nil {
		return fmt.Errorf("npm: sign in: %w", err)
	}
	if tok.Token == "" {
		return fmt.Errorf("npm: sign in: no token (two-factor sign-in isn't supported)")
	}

	var certs []struct {
		ID       int    `json:"id"`
		Provider string `json:"provider"`
		NiceName string `json:"nice_name"`
	}
	if err := d.api(ctx, tok.Token, http.MethodGet, "/nginx/certificates", nil, &certs); err != nil {
		return fmt.Errorf("npm: list certificates: %w", err)
	}
	id := 0
	for _, c := range certs {
		if c.Provider == "other" && c.NiceName == d.cfg.Name {
			id = c.ID
			break
		}
	}
	d.Created = false
	if id == 0 {
		var created struct {
			ID int `json:"id"`
		}
		if err := d.api(ctx, tok.Token, http.MethodPost, "/nginx/certificates", map[string]string{"provider": "other", "nice_name": d.cfg.Name}, &created); err != nil {
			return fmt.Errorf("npm: create certificate: %w", err)
		}
		if created.ID == 0 {
			return fmt.Errorf("npm: create certificate: no id in the answer")
		}
		id, d.Created = created.ID, true
	}

	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	parts := [][2]string{{"certificate", string(leaf)}, {"certificate_key", string(cert.KeyPEM)}}
	if len(chain) > 0 {
		parts = append(parts, [2]string{"intermediate_certificate", string(chain)})
	}
	for _, p := range parts {
		w, err := mw.CreateFormFile(p[0], p[0]+".pem")
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(p[1])); err != nil {
			return err
		}
	}
	if err := mw.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/api/nginx/certificates/%d/upload", d.base, id), &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	if _, err := httpx.Do(d.client, req); err != nil {
		return devmsg.Upload("npm: upload certificate", err)
	}

	// NPM writes the uploaded files but doesn't reload nginx. Saving a host
	// that uses the certificate makes it rewrite that host's configuration,
	// test it and reload nginx, which picks up the new files for every host.
	for _, kind := range hostKinds {
		var hosts []struct {
			ID            int `json:"id"`
			CertificateID int `json:"certificate_id"`
		}
		if err := d.api(ctx, tok.Token, http.MethodGet, "/nginx/"+kind, nil, &hosts); err != nil {
			var se *httpx.StatusError
			if kind == "streams" && errors.As(err, &se) && se.Code == http.StatusNotFound {
				continue
			}
			return fmt.Errorf("npm: list %s: %w", kind, err)
		}
		for _, h := range hosts {
			if h.CertificateID != id {
				continue
			}
			if err := d.api(ctx, tok.Token, http.MethodPut, fmt.Sprintf("/nginx/%s/%d", kind, h.ID), map[string]int{"certificate_id": id}, nil); err != nil {
				return fmt.Errorf("npm: certificate uploaded, but reloading nginx through %s %d failed: %w", kind, h.ID, err)
			}
			d.Unused = false
			return nil
		}
	}
	d.Unused = true
	return nil
}
