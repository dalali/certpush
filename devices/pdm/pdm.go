// Package pdm rotates the management HTTPS certificate on a Proxmox
// Datacenter Manager host through its own API.
package pdm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
)

const uploadPath = "/api2/json/nodes/localhost/certificates/custom"

type Config struct {
	BaseURL, TokenID, TokenSecret, CAFile string
}

var EnvVars = []string{
	"CERTPUSH_PDM_URL", "CERTPUSH_PDM_TOKEN_ID", "CERTPUSH_PDM_TOKEN_SECRET",
	"CERTPUSH_PDM_CA_FILE (optional; trust the initial appliance certificate or CA)",
}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("pdm", "PDM")
	return Config{BaseURL: r.Str("URL", true), TokenID: r.Str("TOKEN_ID", true),
		TokenSecret: r.Str("TOKEN_SECRET", true), CAFile: r.Str("CA_FILE", false)}, r.Err()
}

type Device struct {
	origin, addr, auth string
	client             *http.Client
	settle             time.Duration
}

var _ certpush.Uploader = (*Device)(nil)

func New(cfg Config) (*Device, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" ||
		u.ForceQuery || u.RawQuery != "" || strings.Contains(cfg.BaseURL, "#") {
		return nil, errors.New("pdm: a bare HTTPS management origin is required")
	}
	port := u.Port()
	if port == "" {
		port = "8443"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, errors.New("pdm: invalid management port")
	}
	if !tokenPart(cfg.TokenID) || !tokenPart(cfg.TokenSecret) {
		return nil, errors.New("pdm: valid API token ID and secret are required")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, errors.New("pdm: could not read CA file")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("pdm: could not load CA file into the trust store")
		}
		tlsConfig.RootCAs = pool
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	// https://pdm.proxmox.com/docs/access-control.html#api-tokens
	return &Device{origin: "https://" + addr, addr: addr, auth: "PDMAPIToken=" + cfg.TokenID + ":" + cfg.TokenSecret, settle: 20 * time.Second,
		client: &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}, Timeout: 45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func tokenPart(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c <= ' ' || c >= 0x7f || c == ':' {
			return false
		}
	}
	return true
}

func (d *Device) Name() string    { return "pdm" }
func (d *Device) Address() string { return d.addr }

func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	chain := cert.FullChain()
	if _, err := tls.X509KeyPair(chain, cert.KeyPEM); err != nil {
		return errors.New("pdm: a matching PEM certificate and private key are required")
	}
	// PDM reloads the API certificate itself. Its restart field is a UI
	// compatibility parameter, not a separate restart command.
	// https://github.com/proxmox/proxmox-datacenter-manager/blob/3551410e4d05ed5a7ceff2bc9007a48974ef2a79/server/src/api/nodes/certificates.rs#L77-L147
	body, err := json.Marshal(struct {
		Certificates string `json:"certificates"`
		Key          string `json:"key"`
		Force        bool   `json:"force"`
		Restart      bool   `json:"restart"`
	}{string(chain), string(cert.KeyPEM), true, true})
	if err != nil {
		return errors.New("pdm: could not encode certificate upload")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.origin+uploadPath, bytes.NewReader(body))
	if err != nil {
		return errors.New("pdm: could not build certificate upload")
	}
	req.Header.Set("Authorization", d.auth)
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// The cause stays in the error, so that a lost answer or a timeout
		// isn't taken for a refusal by PDM.
		failed := devmsg.Upload("pdm: upload response unavailable; verify which certificate is served before retrying", err)
		if httpx.ConnectionDropped(err) {
			// A proxy reload can close the accepted upload's connection.
			// Look for the exact leaf before reporting success; do not replay it.
			base := &url.URL{Scheme: "https", Host: d.addr}
			checkErr := served.Within(ctx, d.settle, base, cert.CertPEM, failed)
			if checkErr != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			return checkErr
		}
		return failed
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Preserve the status without reading a reply that may contain key
		// material. A server failure or an unexpected success status does
		// not establish that the upload was refused. Do not replay it.
		status := &httpx.StatusError{Code: resp.StatusCode}
		err := fmt.Errorf("pdm: upload was not confirmed (%w); verify which certificate is served before retrying", status)
		if resp.StatusCode < 300 || resp.StatusCode >= 500 {
			return fmt.Errorf("%w: %w", err, certpush.ErrOutcomeUnknown)
		}
		return err
	}
	// The JSON API returns an array of certificate information after reload.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	var out struct {
		Data []json.RawMessage `json:"data"`
	}
	if err != nil {
		return fmt.Errorf("%w: %w", devmsg.Upload("pdm: upload reply could not be read; verify which certificate is served before retrying", err), certpush.ErrOutcomeUnknown)
	}
	if json.Unmarshal(raw, &out) != nil || len(out.Data) == 0 {
		return fmt.Errorf("pdm: upload reply did not confirm certificate details; verify which certificate is served before retrying: %w", certpush.ErrOutcomeUnknown)
	}
	return nil
}
