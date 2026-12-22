// Package synology imports a certificate into Synology DSM through its web
// API (SYNO.API.Auth to log in, SYNO.Core.Certificate.CRT to find the
// certificate, SYNO.Core.Certificate import to replace it).
//
// The certificate is matched by its description in DSM (Control Panel >
// Security > Certificate). The first run creates it; later runs replace it in
// place, so services keep using it.
package synology

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one DSM box.
type Config struct {
	// BaseURL is the DSM address, for example https://nas01.example.com:5001.
	BaseURL  string
	Username string
	Password string
	// OTPCode is a one-time code for accounts with 2-step verification.
	// A dedicated account without it is easier to automate.
	OTPCode string
	// Description identifies the certificate in DSM. Default "certpush".
	Description string
	// AsDefault makes the certificate the system default. Default true.
	AsDefault  bool
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_SYNOLOGY_URL", "CERTPUSH_SYNOLOGY_USERNAME", "CERTPUSH_SYNOLOGY_PASSWORD",
	"CERTPUSH_SYNOLOGY_OTP (optional)", "CERTPUSH_SYNOLOGY_DESCRIPTION (optional, default certpush)",
	"CERTPUSH_SYNOLOGY_AS_DEFAULT (optional, default true)", "CERTPUSH_SYNOLOGY_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_SYNOLOGY_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("synology", "SYNOLOGY")
	c := Config{
		BaseURL:     r.Str("URL", true),
		Username:    r.Str("USERNAME", true),
		Password:    r.Str("PASSWORD", true),
		OTPCode:     r.Str("OTP", false),
		Description: r.Default("DESCRIPTION", "certpush"),
		AsDefault:   r.Bool("AS_DEFAULT", true),
		Insecure:    r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a Synology DSM box.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a DSM device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("synology", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Description == "" {
		cfg.Description = "certpush"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "synology" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "5001") }

type apiResp struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Error   *struct {
		Code int `json:"code"`
	} `json:"error"`
}

func (d *Device) call(req *http.Request) (json.RawMessage, error) {
	data, err := httpx.Do(d.client, req)
	if err != nil {
		return nil, err
	}
	var r apiResp
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("unexpected answer: %w", err)
	}
	if !r.Success {
		code := 0
		if r.Error != nil {
			code = r.Error.Code
		}
		return nil, fmt.Errorf("DSM error code %d%s", code, hint(code))
	}
	return r.Data, nil
}

func hint(code int) string {
	switch code {
	case 400:
		return " (wrong username or password)"
	case 403, 406:
		return " (2-step verification needed: set CERTPUSH_SYNOLOGY_OTP or use an account without it)"
	case 105:
		return " (the account isn't an administrator)"
	case 119:
		return " (session expired)"
	}
	return ""
}

func (d *Device) entry(q url.Values) string {
	return d.base.String() + "/webapi/entry.cgi?" + q.Encode()
}

func (d *Device) login(ctx context.Context) (sid, token string, err error) {
	q := url.Values{"api": {"SYNO.API.Auth"}, "version": {"6"}, "method": {"login"},
		"account": {d.cfg.Username}, "passwd": {d.cfg.Password}, "format": {"sid"}, "enable_syno_token": {"yes"}}
	if d.cfg.OTPCode != "" {
		q.Set("otp_code", d.cfg.OTPCode)
	}
	// POST keeps the password out of web server logs.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+"/webapi/entry.cgi", strings.NewReader(q.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	raw, err := d.call(req)
	if err != nil {
		return "", "", fmt.Errorf("synology: login: %w", err)
	}
	var out struct {
		SID       string `json:"sid"`
		SynoToken string `json:"synotoken"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.SID == "" {
		return "", "", fmt.Errorf("synology: login: no session id in answer")
	}
	return out.SID, out.SynoToken, nil
}

func (d *Device) findID(ctx context.Context, sid string) (string, error) {
	q := url.Values{"api": {"SYNO.Core.Certificate.CRT"}, "version": {"1"}, "method": {"list"}, "_sid": {sid}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.entry(q), nil)
	if err != nil {
		return "", err
	}
	raw, err := d.call(req)
	if err != nil {
		return "", fmt.Errorf("synology: list certificates: %w", err)
	}
	var out struct {
		Certificates []struct {
			ID   string `json:"id"`
			Desc string `json:"desc"`
		} `json:"certificates"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("synology: list certificates: %w", err)
	}
	for _, c := range out.Certificates {
		if c.Desc == d.cfg.Description {
			return c.ID, nil
		}
	}
	return "", nil
}

// Install replaces (or on the first run creates) the certificate with the
// configured description.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("synology: a private key is required")
	}
	sid, token, err := d.login(ctx)
	if err != nil {
		return err
	}
	defer d.logout(sid)
	id, err := d.findID(ctx, sid)
	if err != nil {
		return err
	}
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, f := range []struct {
		field, name string
		data        []byte
	}{{"key", "privkey.pem", cert.KeyPEM}, {"cert", "cert.pem", leaf}, {"inter_cert", "chain.pem", chain}} {
		if len(f.data) == 0 {
			continue
		}
		w, err := mw.CreateFormFile(f.field, f.name)
		if err != nil {
			return err
		}
		_, _ = w.Write(f.data)
	}
	_ = mw.WriteField("id", id)
	_ = mw.WriteField("desc", d.cfg.Description)
	if d.cfg.AsDefault {
		_ = mw.WriteField("as_default", "true")
	} else {
		_ = mw.WriteField("as_default", "")
	}
	mw.Close()
	q := url.Values{"api": {"SYNO.Core.Certificate"}, "version": {"1"}, "method": {"import"}, "_sid": {sid}}
	if token != "" {
		q.Set("SynoToken", token)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.entry(q), &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if token != "" {
		req.Header.Set("X-SYNO-TOKEN", token)
	}
	if _, err := d.call(req); err != nil {
		return fmt.Errorf("synology: import: %w", err)
	}
	return nil
}

func (d *Device) logout(sid string) {
	q := url.Values{"api": {"SYNO.API.Auth"}, "version": {"6"}, "method": {"logout"}, "_sid": {sid}}
	req, err := http.NewRequest(http.MethodGet, d.entry(q), nil)
	if err == nil {
		_, _ = d.call(req)
	}
}
