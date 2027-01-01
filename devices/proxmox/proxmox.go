// Package proxmox uploads a custom certificate and key to a Proxmox VE node
// or a Proxmox Backup Server through its API
// (POST /api2/json/nodes/{node}/certificates/custom) and restarts the proxy
// (pveproxy or proxmox-backup-proxy) so it serves it.
//
// Both also have their own ACME client; use this provider when the
// certificate comes from elsewhere, for example a central lego run.
package proxmox

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the connection settings for one node.
type Config struct {
	// BaseURL is the API address, for example https://pve01.example.com:8006.
	BaseURL string
	// Node is the node name as shown in the Proxmox UI.
	Node string
	// TokenID is an API token id, for example certpush@pve!deploy.
	TokenID string
	// TokenSecret is the API token secret.
	TokenSecret string
	// Insecure skips TLS verification of the API.
	Insecure bool
	// Product is "pve" (Proxmox VE, the default) or "pbs" (Proxmox Backup
	// Server): they differ in the token header and the default port.
	Product    string
	HTTPClient *http.Client
}

// Env variable names.
const (
	EnvURL         = "CERTPUSH_PROXMOX_URL"
	EnvNode        = "CERTPUSH_PROXMOX_NODE"
	EnvTokenID     = "CERTPUSH_PROXMOX_TOKEN_ID"
	EnvTokenSecret = "CERTPUSH_PROXMOX_TOKEN_SECRET"
	EnvInsecure    = "CERTPUSH_PROXMOX_INSECURE"
)

// ConfigFromEnv reads the CERTPUSH_PROXMOX_* variables.
func ConfigFromEnv() (Config, error) {
	c := Config{
		BaseURL:     os.Getenv(EnvURL),
		Node:        os.Getenv(EnvNode),
		TokenID:     os.Getenv(EnvTokenID),
		TokenSecret: os.Getenv(EnvTokenSecret),
	}
	if v := os.Getenv(EnvInsecure); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("proxmox: %s: %w", EnvInsecure, err)
		}
		c.Insecure = b
	}
	var missing []string
	for _, kv := range [][2]string{{EnvURL, c.BaseURL}, {EnvNode, c.Node}, {EnvTokenID, c.TokenID}, {EnvTokenSecret, c.TokenSecret}} {
		if kv[1] == "" {
			missing = append(missing, kv[0])
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("proxmox: missing settings: %s", strings.Join(missing, ", "))
	}
	return c, nil
}

// PBS env variable names.
const (
	EnvPBSURL         = "CERTPUSH_PBS_URL"
	EnvPBSNode        = "CERTPUSH_PBS_NODE"
	EnvPBSTokenID     = "CERTPUSH_PBS_TOKEN_ID"
	EnvPBSTokenSecret = "CERTPUSH_PBS_TOKEN_SECRET"
	EnvPBSInsecure    = "CERTPUSH_PBS_INSECURE"
)

// PBSConfigFromEnv reads the CERTPUSH_PBS_* variables for a Proxmox Backup
// Server. The node defaults to "localhost", which PBS accepts for itself.
func PBSConfigFromEnv() (Config, error) {
	c := Config{
		BaseURL:     os.Getenv(EnvPBSURL),
		Node:        os.Getenv(EnvPBSNode),
		TokenID:     os.Getenv(EnvPBSTokenID),
		TokenSecret: os.Getenv(EnvPBSTokenSecret),
		Product:     "pbs",
	}
	if c.Node == "" {
		c.Node = "localhost"
	}
	if v := os.Getenv(EnvPBSInsecure); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("proxmoxbackup: %s: %w", EnvPBSInsecure, err)
		}
		c.Insecure = b
	}
	var missing []string
	for _, kv := range [][2]string{{EnvPBSURL, c.BaseURL}, {EnvPBSTokenID, c.TokenID}, {EnvPBSTokenSecret, c.TokenSecret}} {
		if kv[1] == "" {
			missing = append(missing, kv[0])
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("proxmoxbackup: missing settings: %s", strings.Join(missing, ", "))
	}
	return c, nil
}

// Device is a Proxmox VE node or Proxmox Backup Server.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a Proxmox VE device.
func New(cfg Config) (*Device, error) {
	switch cfg.Product {
	case "":
		cfg.Product = "pve"
	case "pve", "pbs":
	default:
		return nil, fmt.Errorf("proxmox: product must be pve or pbs, not %q", cfg.Product)
	}
	d := &Device{cfg: cfg}
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%s: invalid URL %s", d.Name(), httpx.ShowURL(cfg.BaseURL))
	}
	if err := httpx.RequireHTTPS(d.Name(), u); err != nil {
		return nil, err
	}
	if cfg.Node == "" {
		return nil, fmt.Errorf("%s: node name is required", d.Name())
	}
	client := cfg.HTTPClient
	if client == nil {
		// Like every other API provider: honors HTTPS_PROXY and refuses
		// redirects to another host, which would carry the API token and key.
		client = httpx.Client(cfg.Insecure)
	} else {
		// A caller's own client gets the same rule on redirects.
		client = httpx.SameHostRedirects(client)
	}
	d.base, d.client = u, client
	return d, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string {
	if d.cfg.Product == "pbs" {
		return "proxmoxbackup"
	}
	return "proxmox"
}

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.base.Port() != "" {
		return d.base.Host
	}
	if d.cfg.Product == "pbs" {
		return net.JoinHostPort(d.base.Hostname(), "8007")
	}
	return net.JoinHostPort(d.base.Hostname(), "8006")
}

// authHeader is the API token header: PVE joins id and secret with "=",
// PBS with ":".
func (d *Device) authHeader() string {
	if d.cfg.Product == "pbs" {
		return fmt.Sprintf("PBSAPIToken=%s:%s", d.cfg.TokenID, d.cfg.TokenSecret)
	}
	return fmt.Sprintf("PVEAPIToken=%s=%s", d.cfg.TokenID, d.cfg.TokenSecret)
}

type safeTimeout struct{}

func (safeTimeout) Error() string   { return "timed out" }
func (safeTimeout) Timeout() bool   { return true }
func (safeTimeout) Temporary() bool { return false }

// safeCause projects known diagnostics rather than retaining a transport
// error tree that might include request URLs, credentials or device text.
func safeCause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var status *httpx.StatusError
	if errors.As(err, &status) && status != nil {
		facts = append(facts, &httpx.StatusError{Code: status.Code})
	}
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) && trust != nil {
		facts = append(facts, &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")})
	}
	var op *net.OpError
	if errors.As(err, &op) && op != nil && op.Op == "dial" {
		facts = append(facts, &net.OpError{Op: "dial", Err: devmsg.Own("could not open the connection")})
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, safeTimeout{})
	}
	if len(facts) == 0 {
		return devmsg.Own("the upload request or reply did not complete")
	}
	return errors.Join(facts...)
}

// Only an actual standard HTTP transport supports the trace boundary used
// below. A custom global default does not become standard merely because
// the client has no explicit Transport.
func standardTransport(client *http.Client) bool {
	tr := client.Transport
	if tr == nil {
		tr = http.DefaultTransport
	}
	_, ok := tr.(*http.Transport)
	return ok
}

// receiptBodyLimit bounds response reads without logging device text.
const receiptBodyLimit = 2 << 20

// receiptReason is a bounded, certpush-owned diagnostic label. Never derive
// it from response text, JSON keys/values, or certificate identities.
type receiptReason string

func (r receiptReason) Error() string {
	if label := r.CIReason(); label != "" {
		return "receipt: " + label
	}
	return "receipt: unknown"
}

// ProxmoxReceiptReason exposes only the fixed label to diagnostic callers
// via errors.As, including through the renewal and verification wrappers.
func (r receiptReason) ProxmoxReceiptReason() string { return r.CIReason() }

// CIReason exposes only our enumerated constants, never an arbitrary string
// that happens to have the right spelling for a public CI marker.
func (r receiptReason) CIReason() string {
	switch r {
	case receiptReadFailed, receiptTooLarge, receiptLengthMismatch,
		receiptOuterShape, receiptInvalidJSON, receiptDuplicateField,
		receiptMissingData, receiptDataShape, receiptDataCount,
		receiptCertificateShape, receiptFingerprintMissing, receiptFingerprintInvalid,
		receiptFingerprintMismatch, receiptFingerprintRepeated, receiptPEMInvalid,
		receiptPEMMismatch, receiptMetadataInvalid, receiptErrorField,
		receiptStatusField, receiptSuccessField, receiptNestedField, receiptContradictory:
		return string(r)
	default:
		return ""
	}
}

const (
	receiptReadFailed          receiptReason = "body-read-failed"
	receiptTooLarge            receiptReason = "body-too-large"
	receiptLengthMismatch      receiptReason = "body-length-mismatch"
	receiptOuterShape          receiptReason = "outer-shape"
	receiptInvalidJSON         receiptReason = "invalid-json"
	receiptDuplicateField      receiptReason = "duplicate-field"
	receiptMissingData         receiptReason = "data-missing"
	receiptDataShape           receiptReason = "data-shape"
	receiptDataCount           receiptReason = "data-count"
	receiptCertificateShape    receiptReason = "certificate-shape"
	receiptFingerprintMissing  receiptReason = "fingerprint-missing"
	receiptFingerprintInvalid  receiptReason = "fingerprint-invalid"
	receiptFingerprintMismatch receiptReason = "fingerprint-mismatch"
	receiptFingerprintRepeated receiptReason = "fingerprint-repeated"
	receiptPEMInvalid          receiptReason = "pem-invalid"
	receiptPEMMismatch         receiptReason = "pem-mismatch"
	receiptMetadataInvalid     receiptReason = "metadata-invalid"
	receiptErrorField          receiptReason = "error-field"
	receiptStatusField         receiptReason = "status-field"
	receiptSuccessField        receiptReason = "success-field"
	receiptNestedField         receiptReason = "nested-field"
	receiptContradictory       receiptReason = "contradictory-refusal"
)

// Keep the first failure from the existing parser. Later failures must
// neither hide positive evidence nor change the receipt classification.
func (r *receiptReason) note(reason receiptReason) {
	if *r == "" {
		*r = reason
	}
}

// Match JSON field aliases using Unicode simple folding.
func foldKey(s string) string {
	return strings.Map(func(r rune) rune {
		smallest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < smallest {
				smallest = next
			}
		}
		return smallest
	}, s)
}

// nonemptyError distinguishes meaningful error evidence from null/empty
// optional error fields. It does not display the vendor response.
func nonemptyError(field json.RawMessage) bool {
	v := bytes.TrimSpace(field)
	if bytes.Equal(v, []byte("null")) || bytes.Equal(v, []byte(`""`)) {
		return false
	}
	var obj map[string]json.RawMessage
	var list []json.RawMessage
	if len(v) > 0 && v[0] == '{' && json.Unmarshal(v, &obj) == nil && len(obj) == 0 {
		return false
	}
	if len(v) > 0 && v[0] == '[' && json.Unmarshal(v, &list) == nil && len(list) == 0 {
		return false
	}
	return true
}

// Optional status metadata must be consistent with this endpoint's
// complete HTTP 200 success. An absent/null value says nothing; arbitrary
// types, unknown or nonfinal states cannot validate an acknowledgement.
func receiptStatus(field json.RawMessage, httpOnly bool) (valid, positive bool) {
	v := bytes.TrimSpace(field)
	if bytes.Equal(v, []byte("null")) {
		return true, false
	}
	var text string
	if json.Unmarshal(v, &text) == nil {
		switch strings.ToLower(strings.TrimSpace(text)) {
		case "200":
			return true, true
		case "ok", "success", "successful", "completed", "valid":
			return !httpOnly, !httpOnly
		default:
			return false, false
		}
	}
	var code int
	if json.Unmarshal(v, &code) == nil && code == http.StatusOK {
		return true, true
	}
	return false, false
}

// VE requires a single leaf receipt. For PBS, the receipt can list a
// nonempty subset of the submitted chain, starting with the exact leaf;
// each listed certificate must be unique and match a submitted identity.
// The receipt is not evidence that every intermediate is served. A SHA-256
// fingerprint is an identity; subject/issuer alone is not proof.
type fingerprint [sha256.Size]byte

func fingerprintChain(raw []byte) ([]fingerprint, error) {
	var ids []fingerprint
	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) || len(ids) >= 32 {
			return nil, devmsg.Own("invalid certificate chain")
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return nil, devmsg.Own("invalid certificate PEM")
		}
		crt, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, devmsg.Own("invalid certificate DER")
		}
		id := sha256.Sum256(crt.Raw)
		for _, prior := range ids {
			if prior == id {
				return nil, devmsg.Own("repeated certificate in chain")
			}
		}
		ids = append(ids, id)
		rest = bytes.TrimSpace(next)
	}
	if len(ids) == 0 {
		return nil, devmsg.Own("missing certificate chain")
	}
	return ids, nil
}

func certificateInfo(raw json.RawMessage, want []fingerprint) (id fingerprint, valid, positive bool, reason receiptReason) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return id, false, false, receiptCertificateShape
	}
	seen := map[string]bool{}
	valid = true
	var gotFingerprint bool
	var pemIDs []fingerprint
	for dec.More() {
		key, e := dec.Token()
		k, ok := key.(string)
		if e != nil || !ok {
			reason.note(receiptInvalidJSON)
			return id, false, positive, reason
		}
		k = foldKey(k)
		if seen[k] {
			reason.note(receiptDuplicateField)
			valid = false
		}
		seen[k] = true
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			reason.note(receiptInvalidJSON)
			return id, false, positive, reason
		}
		switch k {
		case "FINGERPRINT":
			positive = true
			var field string
			if json.Unmarshal(value, &field) != nil {
				reason.note(receiptFingerprintInvalid)
				valid = false
				continue
			}
			f, e := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(field), ":", ""))
			if e != nil || len(f) != sha256.Size {
				reason.note(receiptFingerprintInvalid)
				valid = false
				continue
			}
			copy(id[:], f)
			gotFingerprint = true
		case "PEM":
			var field string
			if json.Unmarshal(value, &field) != nil {
				reason.note(receiptPEMInvalid)
				valid = false
				continue
			}
			if strings.TrimSpace(field) != "" {
				positive = true
				ids, e := fingerprintChain([]byte(field))
				if e != nil {
					reason.note(receiptPEMInvalid)
					valid = false
				} else {
					pemIDs = ids
				}
			}
		case "SUBJECT", "ISSUER", "FILENAME", "PUBLIC-KEY-TYPE":
			var field string
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, &field) != nil {
				reason.note(receiptMetadataInvalid)
				valid = false
			}
			if k == "SUBJECT" || k == "ISSUER" {
				positive = true
			}
		case "NOTBEFORE", "NOTAFTER", "PUBLIC-KEY-BITS":
			var n json.Number
			if json.Unmarshal(value, &n) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				reason.note(receiptMetadataInvalid)
				valid = false
			}
			if _, e := n.Int64(); e != nil {
				reason.note(receiptMetadataInvalid)
				valid = false
			}
		case "SAN":
			var names []string
			if json.Unmarshal(value, &names) != nil || names == nil {
				reason.note(receiptMetadataInvalid)
				valid = false
			}
		case "ERROR", "ERRORS", "ERRORCODE", "MESSAGE":
			if nonemptyError(value) {
				reason.note(receiptErrorField)
				valid = false
			}
		case "SUCCESS":
			if !bytes.Equal(bytes.TrimSpace(value), []byte("true")) {
				reason.note(receiptSuccessField)
				valid = false
			} else {
				positive = true
			}
		case "STATUS", "HTTP_STATUS", "HTTPSTATUS", "STATUS_CODE", "STATUSCODE":
			ok, got := receiptStatus(value, k != "STATUS")
			if !ok {
				reason.note(receiptStatusField)
				valid = false
			}
			positive = positive || got
		default:
			// Unknown nested envelopes can hide contradictory status.
			v := bytes.TrimSpace(value)
			if len(v) > 0 && (v[0] == '{' || v[0] == '[') {
				reason.note(receiptNestedField)
				valid = false
			}
		}
	}
	end, e := dec.Token()
	if e != nil || end != json.Delim('}') {
		reason.note(receiptInvalidJSON)
		return id, false, positive, reason
	}
	_, e = dec.Token()
	if e != io.EOF {
		reason.note(receiptInvalidJSON)
	}
	if !gotFingerprint {
		reason.note(receiptFingerprintMissing)
	}
	if len(pemIDs) > 0 {
		if !gotFingerprint || pemIDs[0] != id {
			reason.note(receiptPEMMismatch)
			valid = false
		}
		// A returned PEM may include the remainder of the submitted
		// chain, but must not introduce another certificate.
		for _, got := range pemIDs {
			found := false
			for _, expected := range want {
				if expected == got {
					found = true
					break
				}
			}
			if !found {
				reason.note(receiptPEMMismatch)
				valid = false
			}
		}
	}
	return id, e == io.EOF && valid && gotFingerprint, positive, reason
}

func receiptData(raw json.RawMessage, product string, want []fingerprint) (valid, positive bool, reason receiptReason) {
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("null")) || len(raw) == 0 {
		return false, false, receiptDataShape
	}
	switch raw[0] {
	case '{':
		id, ok, got, why := certificateInfo(raw, want)
		if product == "pbs" {
			reason.note(receiptDataShape)
		}
		if len(want) == 0 {
			reason.note(receiptDataCount)
		}
		reason.note(why)
		if len(want) > 0 && id != want[0] {
			reason.note(receiptFingerprintMismatch)
		}
		return product != "pbs" && len(want) > 0 && ok && id == want[0], got || len(raw) > 2, reason
	case '[':
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return false, false, receiptDataShape
		}
		if len(items) == 0 {
			return false, false, receiptDataCount
		}
		// The receipt need not enumerate every submitted intermediate.
		// It must still acknowledge the exact leaf first, without extra
		// or repeated identities, and never be larger than the chain.
		valid = product == "pbs" && len(want) > 0 && len(items) <= len(want)
		if product != "pbs" {
			reason.note(receiptDataShape)
		}
		if len(want) == 0 || len(items) > len(want) {
			reason.note(receiptDataCount)
		}
		matched := map[fingerprint]bool{}
		expected := map[fingerprint]bool{}
		for _, id := range want {
			expected[id] = true
		}
		for i, item := range items {
			id, ok, got, why := certificateInfo(item, want)
			positive = positive || got
			if !ok {
				reason.note(why)
			}
			matches := expected[id] && (i != 0 || len(want) > 0 && id == want[0])
			if !matches {
				reason.note(receiptFingerprintMismatch)
			}
			if matched[id] {
				reason.note(receiptFingerprintRepeated)
			}
			if !ok || !matches || matched[id] {
				valid = false
			}
			matched[id] = true
		}
		return valid, true, reason
	}
	return false, false, receiptDataShape
}

func strictReceiptJSON(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 64 {
			return false
		}
		tok, e := dec.Token()
		if e != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				key, e := dec.Token()
				k, ok := key.(string)
				if e != nil || !ok {
					return false
				}
				k = foldKey(k)
				if seen[k] || !walk(depth+1) {
					return false
				}
				seen[k] = true
			}
			t, e := dec.Token()
			return e == nil && t == json.Delim('}')
		case json.Delim('['):
			for dec.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			t, e := dec.Token()
			return e == nil && t == json.Delim(']')
		default:
			_, delim := tok.(json.Delim)
			return !delim
		}
	}
	if !walk(0) {
		return false
	}
	_, e := dec.Token()
	return e == io.EOF
}

// inspectReceipt uses a streaming scan for conflicting positive fields even
// if a later duplicate/invalid field renders the response unconfirmable.
func inspectReceipt(raw []byte, product string, want []fingerprint) (confirmed, positive bool, reason receiptReason) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return false, false, receiptOuterShape
	}
	seen := map[string]bool{}
	valid, data, refused := utf8.Valid(raw), false, false
	if !valid {
		reason.note(receiptInvalidJSON)
	}

	for dec.More() {
		k, err := dec.Token()
		key, ok := k.(string)
		if err != nil || !ok {
			reason.note(receiptInvalidJSON)
			return false, positive, reason
		}
		key = foldKey(key)
		if seen[key] {
			reason.note(receiptDuplicateField)
			valid = false
		}
		seen[key] = true
		var field json.RawMessage
		if dec.Decode(&field) != nil {
			reason.note(receiptInvalidJSON)
			return false, positive, reason
		}
		switch key {
		case "DATA":
			ok, got, why := receiptData(field, product, want)
			data = data || ok
			positive = positive || got
			if !ok {
				reason.note(why)
				valid = false
			}
		case "ERRORS", "ERROR", "ERRORCODE", "MESSAGE":
			if nonemptyError(field) {
				reason.note(receiptErrorField)
				refused = true
			}
		case "STATUS", "HTTP_STATUS", "HTTPSTATUS", "STATUS_CODE", "STATUSCODE":
			ok, got := receiptStatus(field, key != "STATUS")
			if !ok {
				reason.note(receiptStatusField)
				refused = true
			}
			positive = positive || got
		case "SUCCESS":
			v := bytes.TrimSpace(field)
			if bytes.Equal(v, []byte("true")) {
				positive = true
			} else {
				reason.note(receiptSuccessField)
				refused = true
			}
		default:
			v := bytes.TrimSpace(field)
			if len(v) > 0 && (v[0] == '{' || v[0] == '[') {
				reason.note(receiptNestedField)
				valid = false
			}

		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		reason.note(receiptInvalidJSON)
		return false, positive, reason
	}
	_, err = dec.Token()
	confirmed = err == io.EOF && valid && data && !refused && strictReceiptJSON(raw)
	if err != io.EOF {
		reason.note(receiptInvalidJSON)
	}
	if !data {
		reason.note(receiptMissingData)
	}
	if !confirmed {
		reason.note(receiptInvalidJSON)
	}
	return confirmed, positive, reason
}

// Install uploads the certificate chain and key, replacing the node's custom
// certificate, and asks Proxmox to restart pveproxy.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("%s: a private key is required", d.Name())
	}
	// Validate the leaf, not the combined chain: a separate intermediate
	// must not substitute for a missing leaf.
	if _, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM); err != nil {
		return fmt.Errorf("%s: a matching PEM certificate and private key are required", d.Name())
	}
	want, err := fingerprintChain(cert.FullChain())
	if err != nil {
		return fmt.Errorf("%s: %w", d.Name(), err)
	}
	form := url.Values{}
	form.Set("certificates", string(cert.FullChain()))
	form.Set("key", string(cert.KeyPEM))
	form.Set("force", "1")
	form.Set("restart", "1")
	endpoint := fmt.Sprintf("%s/api2/json/nodes/%s/certificates/custom", d.base.String(), url.PathEscape(d.cfg.Node))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return devmsg.Upload(d.Name()+": cannot build upload", safeCause(err))
	}
	req.GetBody = nil
	var connected, sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				sent.Store(true)
			}
		},
	}))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", d.authHeader())
	// Even same-origin redirects can replay a private-key mutation or
	// turn it into a GET. Override only the copy used for this operation.
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if err := ctx.Err(); err != nil {
		return err
	}
	resp, err := client.Do(req)
	unknown := func(cause error, reason receiptReason) error {
		op := d.Name() + ": upload"
		safe := errors.Join(safeCause(cause), safeCause(ctx.Err()))
		if label := reason.CIReason(); label != "" {
			// OutcomeUnknown deliberately only reports typed cause facts.
			// Put our fixed receipt label in its safe, owned operation text,
			// and retain the marker only after projecting unsafe causes.
			op += " (receipt: " + label + ")"
			safe = errors.Join(safe, reason)
		}
		return devmsg.OutcomeUnknown(op, safe)
	}
	if err != nil {
		standard := standardTransport(&client)
		// Standard transport trace can prove no request reached the HTTP
		// connection. A custom transport that does not emit traces cannot.
		if !standard || connected.Load() || sent.Load() {
			return unknown(err, "")
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return devmsg.Upload(d.Name()+": upload", safeCause(err))
	}
	defer resp.Body.Close()
	status := &httpx.StatusError{Code: resp.StatusCode}
	if resp.StatusCode != http.StatusOK && (resp.StatusCode < 400 || resp.StatusCode >= 500 ||
		resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests) {
		return unknown(status, "")
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, receiptBodyLimit+1))
	confirmed, positive, reason := inspectReceipt(raw, d.cfg.Product, want)
	var bodyReason receiptReason
	switch {
	case readErr != nil:
		bodyReason = receiptReadFailed
	case len(raw) > receiptBodyLimit:
		bodyReason = receiptTooLarge
	case resp.ContentLength > 0 && int64(len(raw)) != resp.ContentLength:
		bodyReason = receiptLengthMismatch
	}
	if resp.StatusCode != http.StatusOK {
		trimmed := bytes.TrimSpace(raw)
		media := strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]))
		declaredJSON := media == "application/json" || strings.HasSuffix(media, "+json")
		malformedJSON := (declaredJSON || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['))) && !strictReceiptJSON(trimmed)
		if positive || bodyReason != "" || malformedJSON {
			if positive {
				bodyReason.note(receiptContradictory)
			}
			bodyReason.note(receiptInvalidJSON)
			return unknown(errors.Join(status, readErr), bodyReason)
		}
		// Explicit 4xx refusal without contradictory
		// positive evidence. Never print vendor response text.
		hint := ""
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			hint = " (the API token was not accepted: check the token ID, with its user and realm, and the secret)"
		case http.StatusForbidden:
			hint = " (the API token lacks a right: Sys.Modify on /nodes/<node> for Proxmox VE, the Admin role on /system/certificates for Proxmox Backup Server; with privilege separation the token itself needs it too)"
		}
		return fmt.Errorf("%s: upload: %w%s", d.Name(), status, hint)
	}
	if bodyReason != "" || !confirmed {
		bodyReason.note(reason)
		return unknown(errors.Join(status, readErr), bodyReason)
	}
	return nil
}
