// Package shelly installs the web server certificate on Shelly Gen2+ firmware 2.0+.
package shelly

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

type Config struct {
	BaseURL  string
	Password string
	// CAFile replaces the system trust store. For subsequent runs after
	// switching to a publicly trusted certificate, remove this setting to
	// use system trust or point it at a bundle that trusts the new chain.
	CAFile string
	// Insecure turns off checking who the device is (not only its
	// certificate's dates): for the first renewal of a device that still
	// serves the certificate it made itself, on a trusted network. Prefer
	// CAFile, or turn it off once certpush has installed a certificate.
	Insecure bool
}

var EnvVars = []string{"CERTPUSH_SHELLY_URL", "CERTPUSH_SHELLY_PASSWORD", "CERTPUSH_SHELLY_CA_FILE (optional; replaces system trust)", "CERTPUSH_SHELLY_INSECURE (optional)"}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("shelly", "SHELLY")
	c := Config{BaseURL: r.Str("URL", true), Password: r.Str("PASSWORD", true), CAFile: r.Str("CA_FILE", false), Insecure: r.Bool("INSECURE", false)}
	return c, r.Err()
}

type Device struct {
	endpoint, addr, password string
	client                   *http.Client
	mu                       sync.Mutex
}

var _ certpush.Uploader = (*Device)(nil)

func New(c Config) (*Device, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("shelly: a plain HTTPS origin without credentials is required")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if p, e := strconv.Atoi(port); e != nil || p < 1 || p > 65535 {
		return nil, errors.New("shelly: invalid HTTPS port")
	}
	if c.Password == "" {
		return nil, errors.New("shelly: admin password is required")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if c.Insecure && c.CAFile != "" {
		return nil, errors.New("shelly: set either a trusted CA file or INSECURE, not both")
	}
	tr.TLSClientConfig.InsecureSkipVerify = c.Insecure //nolint:gosec // opt-in, documented
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, errors.New("shelly: cannot read trusted CA file")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("shelly: invalid trusted CA file")
		}
		tr.TLSClientConfig.RootCAs = roots
	}
	h := &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u.Path = "/rpc"
	return &Device{endpoint: u.String(), addr: net.JoinHostPort(u.Hostname(), port), password: c.Password, client: h}, nil
}

func (d *Device) Name() string    { return "shelly" }
func (d *Device) Address() string { return d.addr }

type state struct {
	realm, nonce, cnonce string
	nc                   uint32
}

// Shelly's SHA-256/qop=auth profile:
// https://shelly-api-docs.shelly.cloud/gen2/General/Authentication/#authentication-over-http
var authParam = regexp.MustCompile(`^\s*([A-Za-z]+)\s*=\s*(?:"([^"\\]*)"|([A-Za-z0-9_-]+))\s*(,|$)`)
var authValue = regexp.MustCompile(`^[A-Za-z0-9._+:/=-]+$`)

func (s *state) challenge(h string) bool {
	if len(h) < 7 || !strings.EqualFold(h[:7], "Digest ") {
		return false
	}
	values := make(map[string]string)
	for rest := h[7:]; len(rest) > 0; {
		m := authParam.FindStringSubmatch(rest)
		if len(m) == 0 {
			return false
		}
		k := strings.ToLower(m[1])
		if _, ok := values[k]; ok {
			return false
		}
		values[k] = m[2] + m[3]
		rest = rest[len(m[0]):]
	}
	if !strings.EqualFold(values["algorithm"], "SHA-256") || values["qop"] != "auth" || !authValue.MatchString(values["nonce"]) || !authValue.MatchString(values["realm"]) {
		return false
	}
	if s.nonce == values["nonce"] && s.realm == values["realm"] {
		return false
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return false
	}
	*s = state{realm: values["realm"], nonce: values["nonce"], cnonce: hex.EncodeToString(b)}
	return true
}

func hash(v string) string { a := sha256.Sum256([]byte(v)); return hex.EncodeToString(a[:]) }
func (s *state) header(password string) string {
	s.nc++
	count := fmt.Sprintf("%08x", s.nc)
	response := hash(strings.Join([]string{hash("admin:" + s.realm + ":" + password), s.nonce, count, s.cnonce, "auth", hash("POST:/rpc")}, ":"))
	return fmt.Sprintf(`Digest username="admin", realm="%s", nonce="%s", uri="/rpc", algorithm=SHA-256, response="%s", qop=auth, nc=%s, cnonce="%s"`, s.realm, s.nonce, response, count, s.cnonce)
}

func (d *Device) rpc(ctx context.Context, s *state, method string, params any, result any) error {
	mutating := method == "Shelly.PutHTTPServerCert" || method == "Shelly.PutHTTPServerKey" || method == "Shelly.Reboot"
	unconfirmed := func(reason string, cause error) error {
		if !mutating {
			return devmsg.Own(reason)
		}
		return uncertainRPC(ctx, reason, cause)
	}
	payload, err := json.Marshal(struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params any    `json:"params,omitempty"`
	}{1, method, params})
	if err != nil {
		return devmsg.Own(fmt.Sprintf("shelly: %s could not encode request", method))
	}
	for tries := 0; tries < 2; tries++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint, bytes.NewReader(payload))
		if err != nil {
			return devmsg.Own(fmt.Sprintf("shelly: %s could not construct request", method))
		}
		req.Header.Set("Content-Type", "application/json")
		if s.nonce != "" {
			req.Header.Set("Authorization", s.header(d.password))
		}
		client := d.client
		if mutating {
			if err := ctx.Err(); err != nil {
				return err
			}
			req.GetBody = nil
			copy := *client
			copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			client = &copy
		}
		resp, err := client.Do(req)
		if err != nil {
			reason := fmt.Sprintf("shelly: %s HTTPS request failed", method)
			if mutating {
				if trust := safeRPCTrustFailure(err); trust != nil {
					return &rpcOutcome{reason: reason, cause: trust}
				}
			}
			return unconfirmed(reason, safeRPCTransportFailure(err))
		}
		if resp.StatusCode == http.StatusUnauthorized {
			_ = resp.Body.Close()
			if tries == 0 && (!mutating || ctx.Err() == nil) && s.challenge(resp.Header.Get("WWW-Authenticate")) {
				continue
			}
			reason := fmt.Sprintf("shelly: %s Digest authentication failed", method)
			if mutating {
				return &rpcOutcome{reason: reason, cause: &httpx.StatusError{Code: resp.StatusCode}}
			}
			return devmsg.Own(reason)
		}
		if mutating && resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			reason := fmt.Sprintf("shelly: %s returned HTTP %d", method, resp.StatusCode)
			status := &httpx.StatusError{Code: resp.StatusCode}
			if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout {
				return &rpcOutcome{reason: reason, cause: status}
			}
			return unconfirmed(reason, status)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return devmsg.Own(fmt.Sprintf("shelly: %s returned HTTP %d", method, resp.StatusCode))
		}
		if err != nil || len(raw) > 65536 {
			return unconfirmed(fmt.Sprintf("shelly: %s response could not be read", method), safeRPCTransportFailure(err))
		}
		// Guard the mutation receipt before unmarshaling: encoding/json
		// can merge or overwrite duplicate fields, including aliases.
		if mutating && !uniqueMutationRPCFields(raw, method) {
			return unconfirmed(fmt.Sprintf("shelly: %s invalid RPC response", method), nil)
		}
		var reply struct {
			ID    int `json:"id"`
			Error *struct {
				Code *int `json:"code"`
			} `json:"error"`
			Result json.RawMessage `json:"result"`
		}
		if json.Unmarshal(raw, &reply) != nil || reply.ID != 1 {
			return unconfirmed(fmt.Sprintf("shelly: %s invalid RPC response", method), nil)
		}
		if reply.Error != nil {
			// A valid error frame and result frame are mutually exclusive.
			// https://shelly-api-docs.shelly.cloud/gen2/General/RPCProtocol/
			if mutating && (reply.Error.Code == nil || *reply.Error.Code == 0 || len(reply.Result) != 0) {
				return unconfirmed(fmt.Sprintf("shelly: %s invalid RPC response", method), nil)
			}
			code := 0
			if reply.Error.Code != nil {
				code = *reply.Error.Code
			}
			reason := fmt.Sprintf("shelly: %s RPC error %d", method, code)
			// A timeout or unavailable service cannot establish whether
			// the device performed the mutation.
			// https://shelly-api-docs.shelly.cloud/gen2/General/CommonErrors/
			if mutating {
				switch code {
				case -104:
					return unconfirmed(reason, context.DeadlineExceeded)
				case -114:
					return unconfirmed(reason, nil)
				}
			}
			return devmsg.Own(reason)
		}
		if len(reply.Result) == 0 || (result != nil && json.Unmarshal(reply.Result, result) != nil) {
			return unconfirmed(fmt.Sprintf("shelly: %s invalid RPC result", method), nil)
		}
		if mutating && method == "Shelly.Reboot" && !validRebootResult(reply.Result) {
			return unconfirmed(fmt.Sprintf("shelly: %s invalid RPC result", method), nil)
		}
		return nil
	}
	return devmsg.Own("shelly: RPC authentication attempts exhausted")
}

type putResult struct {
	Length  *int  `json:"len"`
	Restart *bool `json:"restart_required"`
}

// Install uses the documented server TLS RPCs. No reboot follows an incomplete
// upload, and the next attempt starts each file from the beginning.
// https://shelly-api-docs.shelly.cloud/gen2/General/CustomHTTPSCertificates/
func (d *Device) Install(ctx context.Context, c certpush.Certificate) error {
	chain := c.FullChain()
	if _, err := tls.X509KeyPair(chain, c.KeyPEM); err != nil {
		return errors.New("shelly: an intact PEM certificate and matching private key are required")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var s state
	// Authenticate without sending any private material.
	var status map[string]json.RawMessage
	if err := d.rpc(ctx, &s, "Shelly.GetStatus", nil, &status); err != nil {
		return err
	}
	if s.nonce == "" {
		return errors.New("shelly: enable Digest authentication on the device before issuing certificates")
	}
	for _, file := range []struct {
		method string
		data   []byte
	}{{"Shelly.PutHTTPServerCert", chain}, {"Shelly.PutHTTPServerKey", c.KeyPEM}} {
		const chunk = 1024
		keyUpload := file.method == "Shelly.PutHTTPServerKey"
		partial := func(err error) error {
			if !keyUpload {
				return err
			}
			return fmt.Errorf("%w; the certificate file was already replaced but the matching key is not confirmed; certpush did not reboot. Retry the install or restore the previous matching pair before rebooting", err)
		}
		for off := 0; off < len(file.data); {
			end := min(off+chunk, len(file.data))
			params := struct {
				Data   string `json:"data"`
				Append bool   `json:"append"`
			}{string(file.data[off:end]), off != 0}
			var result putResult
			if err := d.rpc(ctx, &s, file.method, params, &result); err != nil {
				return partial(devmsg.Upload("shelly: "+file.method, err))
			}
			if result.Length == nil || *result.Length != end {
				return partial(uncertainRPC(ctx, fmt.Sprintf("shelly: %s reported an unexpected file length", file.method), nil))
			}
			if result.Restart == nil {
				return partial(uncertainRPC(ctx, fmt.Sprintf("shelly: %s response did not confirm the restart requirement", file.method), nil))
			}
			if end == len(file.data) && keyUpload && !*result.Restart {
				return partial(errors.New("shelly: device did not accept the new certificate and key as a pair"))
			}
			off = end
		}
	}
	// https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Shelly/#shellyreboot
	return d.rpc(ctx, &s, "Shelly.Reboot", nil, nil)
}
