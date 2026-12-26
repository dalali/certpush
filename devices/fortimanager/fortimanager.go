// Package fortimanager rotates the FortiManager appliance's HTTPS and Web
// Service certificate. It does not change any managed FortiGate or CA store.
package fortimanager

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
)

const (
	localPath   = "/cli/global/system/certificate/local"
	adminPath   = "/cli/global/system/admin/setting"
	stageAction = "stage certificate"
	stageOp     = "fortimanager: " + stageAction

	// Fortinet's status codes for invalid data and for no permission. The
	// second is also the answer to a wrong API token, and to one used from an
	// address outside its administrator's trusted hosts.
	// https://community.fortinet.com/fortimanager-27/technical-tip-fortimanager-api-troubleshooting-using-browser-developer-tools-168697
	// https://community.fortinet.com/fortimanager-27/troubleshooting-tip-linux-shows-the-message-no-permission-for-the-resource-when-linux-curl-fortimanager-by-using-rest-api-administrator-201357
	rpcInvalidData  = -10
	rpcNoPermission = -11
)

type Config struct {
	BaseURL, Token, CAFile string
	// AllowLeafOnly is required before issuance: the verified wire contract
	// uploads one leaf, not its intermediates. Clients need the issuer chain.
	AllowLeafOnly bool
}

var EnvVars = []string{
	"CERTPUSH_FORTIMANAGER_URL", "CERTPUSH_FORTIMANAGER_TOKEN",
	"CERTPUSH_FORTIMANAGER_CA_FILE (optional)",
	"CERTPUSH_FORTIMANAGER_ALLOW_LEAF_ONLY (required; clients must have access to intermediate certificates)",
}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("fortimanager", "FORTIMANAGER")
	return Config{BaseURL: r.Str("URL", true), Token: r.Str("TOKEN", true), CAFile: r.Str("CA_FILE", false),
		AllowLeafOnly: r.Bool("ALLOW_LEAF_ONLY", false)}, r.Err()
}

type Device struct {
	origin, addr, token string
	client              *http.Client
	settle              time.Duration // how long the web server gets to come back
	mu                  sync.Mutex
}

var _ certpush.Uploader = (*Device)(nil)

func New(c Config) (*Device, error) {
	if !c.AllowLeafOnly {
		return nil, errors.New("fortimanager: set CERTPUSH_FORTIMANAGER_ALLOW_LEAF_ONLY only if clients can build the trust chain without supplied intermediates")
	}
	u, e := url.Parse(c.BaseURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || strings.Contains(c.BaseURL, "#") {
		return nil, errors.New("fortimanager: a bare HTTPS management origin is required")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, e := strconv.ParseUint(port, 10, 16); e != nil || n == 0 {
		return nil, errors.New("fortimanager: invalid management port")
	}
	if c.Token == "" {
		return nil, errors.New("fortimanager: API token is required")
	}
	for _, r := range c.Token {
		if r <= 32 || r >= 127 {
			return nil, errors.New("fortimanager: invalid API token")
		}
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, errors.New("fortimanager: cannot read management CA file")
		}
		p, e := x509.SystemCertPool()
		if e != nil || !p.AppendCertsFromPEM(b) {
			return nil, errors.New("fortimanager: cannot load management CA file")
		}
		tc.RootCAs = p
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	return &Device{origin: "https://" + addr, addr: addr, token: c.Token, settle: time.Minute,
		client: &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (*Device) Name() string      { return "fortimanager" }
func (d *Device) Address() string { return d.addr }

type fields map[string]string

type rpcRefusal struct {
	operation string
	code      int
}

func (e *rpcRefusal) Error() string {
	if e.code == rpcNoPermission {
		return fmt.Sprintf("fortimanager: %s: login refused: a wrong API token, or its administrator has no permission or doesn't trust this address (RPC %d)", e.operation, e.code)
	}
	return fmt.Sprintf("fortimanager: %s rejected (RPC %d)", e.operation, e.code)
}

func (e *rpcRefusal) SafeError() string { return e.Error() }

// errDropped is a connection the server closed before its answer was
// complete.
var errDropped = errors.New("the connection dropped before the answer was complete")

// API admins with a bearer token are documented for appliance releases
// 7.2.2 and later. Results have an explicit status code, independent of HTTP.
// https://community.fortinet.com/fortimanager-27/technical-tip-using-fortimanager-fortianalyzer-api-113174
// https://community.fortinet.com/fortimanager-27/technical-tip-api-requests-by-using-the-api-token-authentication-method-with-postman-145726
func (d *Device) rpc(ctx context.Context, id int, method, path, op string, data fields, binding *string) error {
	type param struct {
		URL    string   `json:"url"`
		Data   fields   `json:"data,omitempty"`
		Fields []string `json:"fields,omitempty"`
	}
	p := param{URL: path, Data: data}
	if binding != nil {
		p.Fields = []string{"admin_server_cert"}
	}
	b, e := json.Marshal(struct {
		ID     int     `json:"id"`
		Method string  `json:"method"`
		Params []param `json:"params"`
	}{id, method, []param{p}})
	if e != nil {
		return devmsg.Own("fortimanager: could not encode RPC request")
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, d.origin+"/jsonrpc", bytes.NewReader(b))
	if e != nil {
		return devmsg.Own("fortimanager: could not build RPC request")
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Content-Type", "application/json")
	resp, e := d.client.Do(req)
	if e != nil && op == stageAction {
		return devmsg.Wrap(stageOp+" outcome unknown", e)
	}
	if httpx.ConnectionDropped(e) {
		return fmt.Errorf("fortimanager: %s outcome unknown: %w", op, errDropped)
	}
	if e != nil {
		return fmt.Errorf("fortimanager: %s outcome unknown; check HTTPS connectivity and trust before retrying", op)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return devmsg.Own(fmt.Sprintf("fortimanager: %s returned HTTP %d", op, resp.StatusCode))
	}
	const maxResponse = 256 << 10
	r, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if e != nil && op == stageAction {
		return devmsg.Wrap(stageOp+" outcome unknown", e)
	}
	if httpx.ConnectionDropped(e) {
		// Cut off in the middle, unlike a complete answer that makes no sense.
		return fmt.Errorf("fortimanager: %s outcome unknown: %w", op, errDropped)
	}
	var out struct {
		ID     int             `json:"id"`
		Error  json.RawMessage `json:"error"`
		Result []struct {
			URL    string          `json:"url"`
			Data   json.RawMessage `json:"data"`
			Status struct {
				Code *int `json:"code"`
			} `json:"status"`
		} `json:"result"`
	}
	if e != nil || len(r) > maxResponse || json.Unmarshal(r, &out) != nil || out.ID != id ||
		(len(out.Error) > 0 && string(out.Error) != "null") || len(out.Result) != 1 ||
		strings.TrimPrefix(out.Result[0].URL, "/") != strings.TrimPrefix(path, "/") || out.Result[0].Status.Code == nil {
		return devmsg.Own(fmt.Sprintf("fortimanager: %s was not confirmed by the RPC response", op))
	}
	if code := *out.Result[0].Status.Code; code != 0 {
		return &rpcRefusal{operation: op, code: code}
	}
	if binding != nil {
		var setting struct {
			Alias string `json:"admin_server_cert"`
		}
		if json.Unmarshal(out.Result[0].Data, &setting) != nil || strings.TrimSpace(setting.Alias) == "" {
			return errors.New("fortimanager: current admin certificate alias not confirmed")
		}
		*binding = setting.Alias
	}
	return nil
}

func (d *Device) Install(ctx context.Context, c certpush.Certificate) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(c.CertPEM) > 1<<20 || len(c.ChainPEM) > 1<<20 || len(c.KeyPEM) > 1<<20 {
		return errors.New("fortimanager: PEM payload too large")
	}
	b := bytes.TrimSpace(c.CertPEM)
	part, rest := pem.Decode(b)
	if part == nil || part.Type != "CERTIFICATE" || len(part.Headers) > 0 || !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) {
		return errors.New("fortimanager: expected a PEM certificate leaf")
	}
	leaf := pem.EncodeToMemory(part)
	if _, e := tls.X509KeyPair(leaf, c.KeyPEM); e != nil {
		return errors.New("fortimanager: a matching PEM certificate and private key are required")
	}
	parsed, e := x509.ParseCertificate(part.Bytes)
	if e != nil || parsed.IsCA {
		return errors.New("fortimanager: invalid certificate leaf")
	}
	// Confirm any supplied intermediates are the intended chain before the
	// explicit leaf-only path omits them. Never update the global CA store.
	issuers := certpush.Certificate{CertPEM: rest, ChainPEM: c.ChainPEM}.FullChain()
	for chain := bytes.TrimSpace(issuers); len(chain) != 0; chain = bytes.TrimSpace(issuers) {
		block, tail := pem.Decode(chain)
		if !bytes.HasPrefix(chain, []byte("-----BEGIN CERTIFICATE-----")) || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return errors.New("fortimanager: invalid issuer PEM")
		}
		issuer, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !issuer.IsCA || parsed.CheckSignatureFrom(issuer) != nil {
			return errors.New("fortimanager: expected issuers in leaf-first order")
		}
		parsed, issuers = issuer, tail
	}
	var rnd [8]byte
	if _, e = rand.Read(rnd[:]); e != nil {
		return errors.New("fortimanager: could not name staged certificate")
	}
	name := "certpush-" + hex.EncodeToString(rnd[:])
	// The vendor collection documents these resources and property names:
	// https://github.com/fortinet-ansible-dev/ansible-galaxy-fortimanager-collection/blob/main/plugins/modules/fmgr_system_certificate_local.py
	// https://github.com/fortinet-ansible-dev/ansible-galaxy-fortimanager-collection/blob/main/plugins/modules/fmgr_system_admin_setting.py
	// A fresh add leaves the active alias untouched if staging fails.
	if e = d.rpc(ctx, 1, "add", localPath, stageAction, fields{"name": name, "certificate": string(leaf), "private-key": string(c.KeyPEM)}, nil); e != nil {
		return devmsg.Upload(stageOp, e)
	}
	// Retain the previous alias for rollback; certpush checks the exact leaf
	// on a separate fresh connection after Install succeeds.
	e = d.rpc(ctx, 2, "set", adminPath, "set admin HTTPS certificate", fields{"admin_server_cert": name}, nil)
	if errors.Is(e, errDropped) && ctx.Err() == nil {
		// The setting replaces the certificate of the web server that is
		// answering, so its answer can get lost.
		return served.Within(ctx, d.settle, &url.URL{Scheme: "https", Host: d.addr}, leaf, e)
	}
	var refused *rpcRefusal
	// Fortinet documents -10 as invalid data and -11 as no permission.
	// Other or missing statuses are not proof that the switch never happened.
	// https://community.fortinet.com/fortimanager-27/technical-tip-fortimanager-api-troubleshooting-using-browser-developer-tools-168697
	// https://community.fortinet.com/fortimanager-27/technical-tip-managing-the-json-api-call-with-curl-under-linux-gnu-and-how-to-get-delete-and-create-a-user-using-it-126946
	if errors.As(e, &refused) && (refused.code == rpcInvalidData || refused.code == rpcNoPermission) {
		if !d.discardRefusedStage(ctx, name) {
			return errors.Join(e, errors.New("fortimanager: staged certificate cleanup not confirmed; check certificate references before removal"))
		}
	}
	return e
}

// Remove only the fresh alias this run added, after confirming that the
// admin service did not select it. Do not infer global ownership or lack of
// other references for alias names observed on previous runs.
func (d *Device) discardRefusedStage(parent context.Context, name string) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	var active string
	// Fortinet's JSON API documents field selection on GET; the admin
	// settings module names this field for the singleton config resource.
	// https://community.fortinet.com/fortimanager-27/technical-tip-managing-the-json-api-call-with-curl-under-linux-gnu-and-how-to-get-delete-and-create-a-user-using-it-126946
	if d.rpc(ctx, 3, "get", adminPath, "read active admin certificate", nil, &active) != nil ||
		strings.EqualFold(strings.TrimSpace(active), name) {
		return false
	}
	// The local certificate module selects an object by name; the vendor
	// collection's CRUD interface documents a keyed delete.
	// https://docs.ansible.com/projects/ansible/latest/collections/fortinet/fortimanager/fmgr_system_certificate_local_module.html
	// https://github.com/fortinet-ansible-dev/ansible-galaxy-fortimanager-collection/blob/main/plugins/module_utils/napi.py#L647-L652
	return d.rpc(ctx, 4, "delete", localPath+"/"+name, "remove refused certificate", nil, nil) == nil
}
