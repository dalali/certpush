// Package truenas imports a certificate into TrueNAS (SCALE / Community
// Edition and CORE) through its REST API v2.0 and makes it the web UI
// certificate.
//
// TrueNAS won't replace a certificate in place, so each run imports a new
// one named <prefix>-<timestamp>, switches the web UI to it and restarts the
// UI. TrueNAS 25.04 and later mark the REST API as deprecated in favour of
// the WebSocket API; it still works there, but plan for the change.
package truenas

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one TrueNAS system.
type Config struct {
	// BaseURL is the web UI address, for example https://nas01.example.com.
	BaseURL string
	// APIKey is created under the user menu > API Keys.
	APIKey string
	// NamePrefix names imported certificates. Default "certpush".
	NamePrefix string
	// Cleanup deletes older certificates with the prefix after switching.
	Cleanup    bool
	Insecure   bool
	HTTPClient *http.Client
	now        func() time.Time
	pollEvery  time.Duration
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_TRUENAS_URL", "CERTPUSH_TRUENAS_API_KEY",
	"CERTPUSH_TRUENAS_NAME_PREFIX (optional, default certpush)", "CERTPUSH_TRUENAS_CLEANUP (optional)",
	"CERTPUSH_TRUENAS_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_TRUENAS_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("truenas", "TRUENAS")
	c := Config{
		BaseURL:    r.Str("URL", true),
		APIKey:     r.Str("API_KEY", true),
		NamePrefix: r.Default("NAME_PREFIX", "certpush"),
		Cleanup:    r.Bool("CLEANUP", false),
		Insecure:   r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a TrueNAS system.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a TrueNAS device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("truenas", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.pollEvery == 0 {
		cfg.pollEvery = 2 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "truenas" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

func (d *Device) api(ctx context.Context, method, path string, body any, out any) error {
	h := map[string]string{"Authorization": "Bearer " + d.cfg.APIKey}
	return httpx.JSON(ctx, d.client, method, d.base.String()+"/api/v2.0"+path, h, body, out)
}

func (d *Device) waitJob(ctx context.Context, id int) error {
	for {
		var jobs []struct {
			State string `json:"state"`
			Error string `json:"error"`
		}
		if err := d.api(ctx, http.MethodGet, fmt.Sprintf("/core/get_jobs?id=%d", id), nil, &jobs); err != nil {
			return err
		}
		if len(jobs) == 1 {
			switch jobs[0].State {
			case "SUCCESS":
				return nil
			case "FAILED", "ABORTED":
				return fmt.Errorf("job %d %s: %s", id, strings.ToLower(jobs[0].State), jobs[0].Error)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d.cfg.pollEvery):
		}
	}
}

type certEntry struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// Install imports the certificate, makes it the web UI certificate and
// restarts the web UI.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("truenas: a private key is required")
	}
	name := d.cfg.NamePrefix + "-" + strings.ReplaceAll(httpx.Stamp(d.cfg.now()), "-", "")
	var job json.RawMessage
	err := d.api(ctx, http.MethodPost, "/certificate", map[string]any{
		"create_type": "CERTIFICATE_CREATE_IMPORTED",
		"name":        name,
		"certificate": string(cert.FullChain()),
		"privatekey":  string(cert.KeyPEM),
	}, &job)
	if err != nil {
		return fmt.Errorf("truenas: import %s: %w", name, err)
	}
	var jobID int
	if json.Unmarshal(job, &jobID) == nil && jobID > 0 {
		if err := d.waitJob(ctx, jobID); err != nil {
			return fmt.Errorf("truenas: import %s: %w", name, err)
		}
	}
	var found []certEntry
	if err := d.api(ctx, http.MethodGet, "/certificate?name="+url.QueryEscape(name), nil, &found); err != nil || len(found) == 0 {
		return fmt.Errorf("truenas: imported %s but could not find it: %v", name, err)
	}
	if err := d.api(ctx, http.MethodPut, "/system/general", map[string]int{"ui_certificate": found[0].ID}, nil); err != nil {
		return fmt.Errorf("truenas: set web UI certificate: %w", err)
	}
	if d.cfg.Cleanup {
		var all []certEntry
		if err := d.api(ctx, http.MethodGet, "/certificate", nil, &all); err == nil {
			for _, c := range all {
				if c.ID != found[0].ID && strings.HasPrefix(c.Name, d.cfg.NamePrefix+"-") {
					_ = d.api(ctx, http.MethodDelete, fmt.Sprintf("/certificate/id/%d", c.ID), nil, nil)
				}
			}
		}
	}
	// The UI restarts with the new certificate; the call may drop the connection.
	_ = d.api(ctx, http.MethodGet, "/system/general/ui_restart", nil, nil)
	return nil
}
