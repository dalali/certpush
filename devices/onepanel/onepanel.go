// Package onepanel installs a certificate on one hosted 1Panel website, not on
// the 1Panel management UI. Enable HTTPS on the target website before use.
package onepanel

import (
	"bytes"
	"context"
	"crypto/md5" // Required by the documented 1Panel v2 legacy API signing protocol.
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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

// Config selects an HTTPS panel API, a website ID, and the hosted TLS listener.
type Config struct {
	BaseURL    string
	APIKey     string
	WebsiteID  uint64
	VerifyAddr string
	// Insecure turns off server authentication for the panel (it is still
	// HTTPS; 1Panel's panel SSL is self-signed unless you give it your own):
	// anyone on the path could pose as it. Only for trusted private networks.
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{
	"CERTPUSH_ONEPANEL_URL",
	"CERTPUSH_ONEPANEL_API_KEY",
	"CERTPUSH_ONEPANEL_WEBSITE_ID",
	"CERTPUSH_ONEPANEL_VERIFY_ADDR",
	"CERTPUSH_ONEPANEL_INSECURE (optional)",
}

// ConfigFromEnv reads the CERTPUSH_ONEPANEL_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("onepanel", "ONEPANEL")
	c := Config{
		BaseURL:    r.Str("URL", true),
		APIKey:     r.Str("API_KEY", true),
		VerifyAddr: r.Str("VERIFY_ADDR", true),
		Insecure:   r.Bool("INSECURE", false),
	}
	id := r.Str("WEBSITE_ID", true)
	if err := r.Err(); err != nil {
		return c, err
	}
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil || n == 0 {
		return c, fmt.Errorf("onepanel: CERTPUSH_ONEPANEL_WEBSITE_ID must be a positive integer")
	}
	c.WebsiteID = n
	return c, nil
}

// Device is one hosted website managed by 1Panel.
type Device struct {
	cfg      Config
	endpoint string
	client   *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New validates the panel and hosted website settings.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return nil, fmt.Errorf("onepanel: URL must be an HTTPS panel URL without credentials, query, or fragment")
	}
	if strings.TrimSpace(cfg.APIKey) == "" || cfg.WebsiteID == 0 {
		return nil, fmt.Errorf("onepanel: API key and positive website ID are required")
	}
	host, port, err := net.SplitHostPort(cfg.VerifyAddr)
	if err != nil || host == "" || strings.ContainsAny(host, "/\\?#@ \t\r\n") {
		return nil, fmt.Errorf("onepanel: verification address must be host:port")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("onepanel: verification address needs a valid numeric port")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	c := *client
	// A redirect must never replay the signed request or PEM private key.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v2/websites/" + strconv.FormatUint(cfg.WebsiteID, 10) + "/https"
	return &Device{cfg: cfg, endpoint: u.String(), client: &c}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "onepanel" }

// Address implements certpush.Device, returning the hosted website's listener.
func (d *Device) Address() string { return d.cfg.VerifyAddr }

// Wire fields common to the HTTPS GET response and the update request. Carry
// settings forward instead of using the panel UI's defaults on renewal.
// https://github.com/1Panel-dev/1Panel/blob/v2.6.1/agent/app/dto/response/website.go
// https://github.com/1Panel-dev/1Panel/blob/v2.6.1/agent/app/dto/request/website.go
type httpsSettings struct {
	Enable   bool     `json:"enable"`
	HTTPMode string   `json:"httpConfig"`
	Protocol []string `json:"SSLProtocol"`
	Ciphers  string   `json:"algorithm"`
	HSTS     *bool    `json:"hsts"`
	HSTSSubs *bool    `json:"hstsIncludeSubDomains"`
	HTTP3    *bool    `json:"http3"`
	Ports    []int    `json:"httpsPorts,omitempty"`
}

type siteHTTPS struct {
	httpsSettings
	RedirectPort    *int  `json:"siteRedirectPort"`
	ManagedRedirect *bool `json:"redirectPortManaged"`
}

type updateHTTPS struct {
	httpsSettings
	WebsiteID   uint64 `json:"websiteId"`
	Type        string `json:"type"`
	ImportType  string `json:"importType"`
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"privateKey"`
	Redirect    *int   `json:"httpsRedirectPort,omitempty"`
}

// Install reads the site's HTTPS settings, then imports and applies the PEM
// chain and matching private key in the website HTTPS update call.
//
// API and permissions: https://github.com/1Panel-dev/1Panel/blob/v2.6.1/agent/app/api/v2/website.go
// Manual paste mode: https://1panel.pro/docs/v2/user_manual/websites/website_config_basic/
// Wire values: https://github.com/1Panel-dev/1Panel/blob/v2.6.1/agent/app/service/website_utils.go
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	chain := cert.FullChain()
	if _, err := tls.X509KeyPair(chain, cert.KeyPEM); err != nil {
		return fmt.Errorf("onepanel: a valid certificate and matching PEM private key are required")
	}
	var current siteHTTPS
	if err := d.request(ctx, http.MethodGet, nil, &current); err != nil {
		return fmt.Errorf("onepanel: read website HTTPS settings: %w", err)
	}
	if !current.Enable {
		return fmt.Errorf("onepanel: HTTPS must already be enabled on the target website")
	}
	switch current.HTTPMode {
	case "HTTPSOnly", "HTTPAlso", "HTTPToHTTPS":
	default:
		return fmt.Errorf("onepanel: unsupported website HTTPS settings")
	}
	if len(current.Protocol) == 0 || current.Ciphers == "" ||
		current.HSTS == nil || current.HSTSSubs == nil || current.HTTP3 == nil {
		return fmt.Errorf("onepanel: incomplete website HTTPS settings; refusing to change defaults")
	}
	update := updateHTTPS{httpsSettings: current.httpsSettings, WebsiteID: d.cfg.WebsiteID,
		Type: "manual", ImportType: "paste", Certificate: string(chain), PrivateKey: string(cert.KeyPEM)}
	if current.HTTPMode == "HTTPToHTTPS" && current.RedirectPort != nil {
		if current.ManagedRedirect == nil {
			return fmt.Errorf("onepanel: cannot preserve the website redirect configuration")
		}
		if *current.ManagedRedirect {
			n := *current.RedirectPort
			if n < 1 || n > 65535 {
				return fmt.Errorf("onepanel: invalid website redirect port")
			}
			update.Redirect = current.RedirectPort
		}
	}
	if err := d.request(ctx, http.MethodPost, update, nil); err != nil {
		return devmsg.Upload("onepanel: apply website certificate", err)
	}
	return nil
}

// 1Panel v2 API authentication: https://1panel.pro/docs/v2/dev_manual/api_manual/
// The response envelope can report an API error with HTTP 200:
// https://github.com/1Panel-dev/1Panel/blob/v2.6.1/agent/app/api/v2/helper/helper.go
func (d *Device) request(ctx context.Context, method string, payload, out any) error {
	var b []byte
	if payload != nil {
		var err error
		b, err = json.Marshal(payload)
		if err != nil {
			return devmsg.Own("could not encode the API request")
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, d.endpoint, bytes.NewReader(b))
	if err != nil {
		return devmsg.Own("could not create the API request")
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	sum := md5.Sum([]byte("1panel" + d.cfg.APIKey + stamp))
	req.Header.Set("1Panel-Token", hex.EncodeToString(sum[:]))
	req.Header.Set("1Panel-Timestamp", stamp)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost {
		return d.writeHTTPS(ctx, req)
	}
	res, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return devmsg.Own("API request failed; check connectivity and panel TLS")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return devmsg.Own(fmt.Sprintf("HTTP %d", res.StatusCode))
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(body) > limit {
		return devmsg.Own("could not read the API response")
	}
	var envelope struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.Code < 100 || envelope.Code > 599 {
		return devmsg.Own("invalid API response")
	}
	// Never relay response messages (they may echo the upload or credentials).
	if envelope.Code != http.StatusOK {
		return devmsg.Own(fmt.Sprintf("API code %d", envelope.Code))
	}
	if out != nil && (len(envelope.Data) == 0 || bytes.Equal(envelope.Data, []byte("null")) ||
		json.Unmarshal(envelope.Data, out) != nil) {
		return devmsg.Own("invalid API response data")
	}
	return nil
}
