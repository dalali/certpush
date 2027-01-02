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
	"syscall"
	"time"
	"unicode/utf8"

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

// rpcObject decodes the receipt objects without allowing duplicate or
// case-conflicting field names to silently replace earlier evidence.
func rpcObject(data []byte) (map[string]json.RawMessage, error) {
	invalid := errors.New("invalid FortiManager RPC object")
	if !utf8.Valid(data) {
		return nil, invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, invalid
	}
	out := make(map[string]json.RawMessage)
	seen := make(map[string]bool)
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		if err != nil || !ok || seen[strings.ToLower(name)] {
			return nil, invalid
		}
		seen[strings.ToLower(name)] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, invalid
		}
		out[strings.ToLower(name)] = value
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return nil, invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, invalid
	}
	return out, nil
}

// rpcCause exposes only fixed, typed facts through the entire error tree.
func rpcCause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded,
		io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET,
		syscall.ECONNREFUSED, syscall.EPIPE, http.ErrSchemeMismatch} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	if httpx.ConnectionDropped(err) {
		facts = append(facts, errDropped)
	}
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) {
		facts = append(facts, &tls.CertificateVerificationError{Err: errors.New("TLS certificate verification failed")})
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		facts = append(facts, &net.DNSError{Err: "DNS lookup failed", IsTimeout: dns.IsTimeout, IsNotFound: dns.IsNotFound})
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		facts = append(facts, context.DeadlineExceeded)
	}
	if len(facts) == 0 {
		// Do not retain the URL, arbitrary text, or the original error.
		return &net.OpError{Op: "request", Err: errors.New("RPC request or response failed")}
	}
	return errors.Join(facts...)
}

type rpcReceipt struct {
	code int
	data json.RawMessage
}

func parseRPCReceipt(data []byte, id int, path string) (rpcReceipt, error) {
	invalid := errors.New("FortiManager RPC receipt not confirmed")
	out, err := rpcObject(data)
	if err != nil {
		return rpcReceipt{}, invalid
	}
	var replyID *int
	var results []json.RawMessage
	if json.Unmarshal(out["id"], &replyID) != nil || replyID == nil || *replyID != id ||
		(len(out["error"]) != 0 && string(out["error"]) != "null") ||
		json.Unmarshal(out["result"], &results) != nil || len(results) != 1 {
		return rpcReceipt{}, invalid
	}
	row, err := rpcObject(results[0])
	if err != nil {
		return rpcReceipt{}, invalid
	}
	var replyURL string
	if json.Unmarshal(row["url"], &replyURL) != nil || strings.TrimPrefix(replyURL, "/") != strings.TrimPrefix(path, "/") {
		return rpcReceipt{}, invalid
	}
	status, err := rpcObject(row["status"])
	var code *int
	if err != nil || json.Unmarshal(status["code"], &code) != nil || code == nil {
		return rpcReceipt{}, invalid
	}
	return rpcReceipt{code: *code, data: row["data"]}, nil
}

// API admins with a bearer token are documented for appliance releases
// 7.2.2 and later. Results have an explicit status code, independent of HTTP.
// https://community.fortinet.com/fortimanager-27/technical-tip-using-fortimanager-fortianalyzer-api-113174
// https://community.fortinet.com/fortimanager-27/technical-tip-api-requests-by-using-the-api-token-authentication-method-with-postman-145726
func (d *Device) rpc(ctx context.Context, id int, method, path, op string, data fields, binding *string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	mutation := method == "add" || method == "set" || method == "delete"
	unknown := func(detail string, cause error) error {
		if mutation {
			return devmsg.OutcomeUnknown("fortimanager: "+op+detail, cause)
		}
		return devmsg.Upload("fortimanager: "+op+detail, cause)
	}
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
	// Mutations must not be replayed by a redirect or transport retry.
	client := d.client
	if mutation {
		req.GetBody = nil
		copy := *d.client
		copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &copy
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	resp, e := client.Do(req)
	if e != nil {
		return unknown("", errors.Join(rpcCause(e), ctx.Err()))
	}
	defer resp.Body.Close()
	const maxResponse = 256 << 10
	r, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if len(r) > maxResponse {
		readErr = errors.New("FortiManager response exceeds limit")
	} else if resp.ContentLength > 0 && int64(len(r)) != resp.ContentLength && readErr == nil {
		readErr = io.ErrUnexpectedEOF
	}
	var receipt rpcReceipt
	var receiptErr error
	if readErr == nil {
		receipt, receiptErr = parseRPCReceipt(r, id, path)
	}
	if resp.StatusCode != http.StatusOK {
		status := &httpx.StatusError{Code: resp.StatusCode}
		// An intermediary may time out, redirect or throttle after a
		// mutation. A malformed JSON refusal is not complete evidence.
		trimmed := bytes.TrimSpace(r)
		declaredJSON := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "json") ||
			bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("["))
		if resp.StatusCode >= 500 || resp.StatusCode < 400 ||
			resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests ||
			readErr != nil || (declaredJSON && receiptErr != nil) ||
			(receiptErr == nil && receipt.code != rpcInvalidData && receipt.code != rpcNoPermission) {
			return unknown("", errors.Join(status, rpcCause(readErr), ctx.Err()))
		}
		// Preserve an exact, compatible RPC refusal as well as HTTP
		// status. Bare HTTP refusals are not evidence for cleanup.
		if receiptErr == nil && (receipt.code == rpcInvalidData || receipt.code == rpcNoPermission) && ctx.Err() == nil {
			return devmsg.Upload("fortimanager: "+op, errors.Join(status, &rpcRefusal{operation: op, code: receipt.code}))
		}
		return devmsg.Upload("fortimanager: "+op, status)
	}
	if readErr != nil {
		return unknown("", errors.Join(rpcCause(readErr), ctx.Err()))
	}
	if receiptErr != nil {
		return unknown(" was not confirmed by the RPC response", receiptErr)
	}
	if receipt.code != 0 {
		refused := &rpcRefusal{operation: op, code: receipt.code}
		// Only documented explicit invalid-data or permission refusals
		// prove that no requested change occurred. Other RPC failure codes
		// do not establish whether a mutation was partially applied.
		if mutation && receipt.code != rpcInvalidData && receipt.code != rpcNoPermission {
			return unknown(fmt.Sprintf(" (RPC %d)", receipt.code), refused)
		}
		return refused
	}
	if binding != nil {
		setting, err := rpcObject(receipt.data)
		var alias string
		if err != nil || json.Unmarshal(setting["admin_server_cert"], &alias) != nil || strings.TrimSpace(alias) == "" {
			return errors.New("fortimanager: current admin certificate alias not confirmed")
		}
		*binding = alias
	}
	return nil
}

func (d *Device) Install(ctx context.Context, c certpush.Certificate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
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
		var refused *rpcRefusal
		if errors.Is(e, certpush.ErrOutcomeUnknown) || (!errors.As(e, &refused) && !errors.Is(e, context.Canceled) && !errors.Is(e, context.DeadlineExceeded)) {
			return retainedStage(name, devmsg.Upload(stageOp, e))
		}
		return devmsg.Upload(stageOp, e)
	}
	// Retain the previous alias; certpush does not roll back the binding.
	// It checks the exact leaf on a fresh connection after Install succeeds.
	e = d.rpc(ctx, 2, "set", adminPath, "set admin HTTPS certificate", fields{"admin_server_cert": name}, nil)
	if errors.Is(e, errDropped) && ctx.Err() == nil {
		// The setting replaces the certificate of the web server that is
		// answering, so its answer can get lost.
		return retainedStage(name, served.Within(ctx, d.settle, &url.URL{Scheme: "https", Host: d.addr}, leaf, e))
	}
	var refused *rpcRefusal
	// Fortinet documents -10 as invalid data and -11 as no permission.
	// Other or missing statuses are not proof that the switch never happened.
	// https://community.fortinet.com/fortimanager-27/technical-tip-fortimanager-api-troubleshooting-using-browser-developer-tools-168697
	// https://community.fortinet.com/fortimanager-27/technical-tip-managing-the-json-api-call-with-curl-under-linux-gnu-and-how-to-get-delete-and-create-a-user-using-it-126946
	if ctx.Err() == nil && !errors.Is(e, certpush.ErrOutcomeUnknown) && errors.As(e, &refused) && (refused.code == rpcInvalidData || refused.code == rpcNoPermission) {
		discarded, selected := d.discardRefusedStage(ctx, name)
		if selected {
			// The exact fresh alias is active despite the refusal. Do not
			// delete it or report a definite refusal.
			return retainedStage(name, devmsg.OutcomeUnknown("fortimanager: set admin HTTPS certificate contradicted by active alias", e))
		}
		if discarded {
			return e
		}
	}
	return retainedStage(name, e)
}

// stageRetainedError carries the generated alias (never vendor response text)
// through the safe error summarizer, without changing the causal tree.
type stageRetainedError struct {
	name string
	err  error
}

func (e *stageRetainedError) Error() string {
	// rpc already seals its response and causes; served.Within adds only
	// its own diagnostics. Keep those diagnostics as well as the alias.
	return e.err.Error() + "; fortimanager: staged certificate cleanup not confirmed; alias " + e.name + " may remain; inspect the active alias before retrying and retain the staged alias unless verified unused by all certificate references"
}
func (e *stageRetainedError) SafeError() string { return e.Error() }
func (e *stageRetainedError) Unwrap() error     { return e.err }

func retainedStage(name string, err error) error {
	if err == nil {
		return nil
	}
	return &stageRetainedError{name: name, err: err}
}

// Remove only the fresh alias this run added, after confirming that the
// admin service did not select it. Do not infer global ownership or lack of
// other references for alias names observed on previous runs.
func (d *Device) discardRefusedStage(parent context.Context, name string) (discarded, selected bool) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	var active string
	// Fortinet's JSON API documents field selection on GET; the admin
	// settings module names this field for the singleton config resource.
	// https://community.fortinet.com/fortimanager-27/technical-tip-managing-the-json-api-call-with-curl-under-linux-gnu-and-how-to-get-delete-and-create-a-user-using-it-126946
	if d.rpc(ctx, 3, "get", adminPath, "read active admin certificate", nil, &active) != nil {
		return false, false
	}
	if strings.EqualFold(strings.TrimSpace(active), name) {
		return false, true
	}
	// The local certificate module selects an object by name; the vendor
	// collection's CRUD interface documents a keyed delete.
	// https://docs.ansible.com/projects/ansible/latest/collections/fortinet/fortimanager/fmgr_system_certificate_local_module.html
	// https://github.com/fortinet-ansible-dev/ansible-galaxy-fortimanager-collection/blob/main/plugins/module_utils/napi.py#L647-L652
	return d.rpc(ctx, 4, "delete", localPath+"/"+name, "remove refused certificate", nil, nil) == nil, false
}
