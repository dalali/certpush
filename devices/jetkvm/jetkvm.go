// Package jetkvm renews the Classic JetKVM web certificate using its
// documented Admin-token API (Classic firmware 0.5.12). Bootstrap a hostname-valid trusted HTTPS
// connection through the device UI first; this provider never sends a
// private key or a token over cleartext or disables TLS authentication.
// If a custom CA bundle is used, it must trust both the bootstrap and
// renewed certificates to keep later API requests working.
package jetkvm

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
	"github.com/dalali/certpush/internal/envcfg"
)

// Config names a JetKVM Classic HTTPS origin, an Admin token and optional PEM CA.
type Config struct {
	BaseURL    string
	AdminToken string
	CAFile     string
}

// EnvVars describes JetKVM provider configuration.
var EnvVars = []string{"CERTPUSH_JETKVM_URL", "CERTPUSH_JETKVM_ADMIN_TOKEN", "CERTPUSH_JETKVM_CA_FILE (optional)"}

// ConfigFromEnv returns configuration for a Classic JetKVM.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("jetkvm", "JETKVM")
	return Config{BaseURL: r.Str("URL", true), AdminToken: r.Str("ADMIN_TOKEN", true),
		CAFile: r.Str("CA_FILE", false)}, r.Err()
}

// Device represents a Classic JetKVM management web interface.
type Device struct {
	target  string
	address string
	token   string
	server  string
	client  *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New configures a server-authenticated HTTPS connection to JetKVM.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" ||
		(u.Path != "" && u.Path != "/") {
		return nil, errors.New("jetkvm: a trusted HTTPS origin is required")
	}
	if cfg.AdminToken == "" || strings.ContainsAny(cfg.AdminToken, " \t\r\n") {
		return nil, errors.New("jetkvm: a valid Admin API token is required")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, errors.New("jetkvm: invalid HTTPS port")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		data, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, errors.New("jetkvm: could not read the configured PEM CA file")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, errors.New("jetkvm: CA file has no usable PEM certificates")
		}
		tlsConfig.RootCAs = pool
	}
	u.Path = "/api/rpc"
	transport := &http.Transport{TLSClientConfig: tlsConfig}
	return &Device{target: u.String(), address: net.JoinHostPort(u.Hostname(), port),
		token: cfg.AdminToken, server: u.Hostname(), client: &http.Client{
			Timeout: 45 * time.Second, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "jetkvm" }

// Address implements certpush.Device.
func (d *Device) Address() string { return d.address }

// customCert is the "state" parameter of setTLSState for a certificate we
// supply: the chain and key in PEM, and the "custom" mode that selects them.
type customCert struct {
	ChainPEM string `json:"certificate"`
	KeyPEM   string `json:"privateKey"`
	Kind     string `json:"mode"`
}

type rpcRequest struct {
	JSONRPC string                `json:"jsonrpc"`
	ID      int                   `json:"id"`
	Method  string                `json:"method"`
	Params  map[string]customCert `json:"params"`
}

// Install replaces the fixed custom certificate slot. Replacing either an
// existing or a different currently enabled TLS mode takes effect in the
// active listener via the firmware's certificate lookup, without restarting
// the device. certpush verifies the result separately.
//
// Protocol: https://github.com/jetkvm/kvm/blob/release/0.5.12/API.md
// Classic state and apply semantics: https://github.com/jetkvm/kvm/blob/release/0.5.12/web_tls.go
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	chain := cert.FullChain()
	if _, err := tls.X509KeyPair(chain, cert.KeyPEM); err != nil {
		return errors.New("jetkvm: a certificate chain and matching private key are required")
	}
	leaf, err := certpush.LeafFromPEM(cert.CertPEM)
	if err != nil || leaf.VerifyHostname(d.server) != nil {
		return errors.New("jetkvm: certificate must match the HTTPS admin hostname")
	}
	payload, err := json.Marshal(rpcRequest{"2.0", 1, "setTLSState",
		map[string]customCert{"state": {ChainPEM: string(chain), KeyPEM: string(cert.KeyPEM), Kind: "custom"}}})
	if err != nil {
		return errors.New("jetkvm: could not encode TLS state")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.target, bytes.NewReader(payload))
	if err != nil {
		return errors.New("jetkvm: could not construct API request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.token)
	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("jetkvm: HTTPS API request failed; check the connection and server trust")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jetkvm: TLS state request failed (HTTP %d)", resp.StatusCode)
	}
	const maxReply = 64 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	var reply struct {
		Version string          `json:"jsonrpc"`
		ID      int             `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err != nil || len(b) > maxReply || json.Unmarshal(b, &reply) != nil || reply.Version != "2.0" || reply.ID != 1 {
		return errors.New("jetkvm: invalid JSON-RPC response")
	}
	if reply.Error != nil {
		return fmt.Errorf("jetkvm: TLS state rejected (JSON-RPC code %d)", reply.Error.Code)
	}
	if len(reply.Result) == 0 {
		return errors.New("jetkvm: missing JSON-RPC result")
	}
	return nil
}
