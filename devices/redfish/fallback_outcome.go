package redfish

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
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/dalali/certpush"
)

// Classify both attempts of the existing compatibility path. DSP0266
// §7.11 describes a Redfish action error as not processed; DSP2065
// ActionParameterValueFormatError identifies the exact action, parameter
// and submitted value, with corrected resubmission after failure.
// https://redfish.dmtf.org/schemas/DSP0266_1.20.1.html
// https://redfish.dmtf.org/registries/DSP2065_2024.1.html
// A bare HTTP 400 or a different/ambiguous error is not evidence that a
// different payload is safe; only the precise complete standardized
// refusal permits the already-existing one corrected leaf-only attempt.
func (d *Device) replaceCertificateAttempt(ctx context.Context, path string, body map[string]any) (attempted, correction bool, result error) {
	data, err := json.Marshal(body)
	if err != nil {
		return false, false, errors.New("redfish: could not encode replacement request")
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return false, false, errors.New("redfish: replacement target is not a local path")
	}
	target, err := url.Parse(d.base.String() + path)
	if err != nil || target.Scheme != d.base.Scheme || !strings.EqualFold(target.Host, d.base.Host) || target.User != nil || target.Fragment != "" {
		return false, false, errors.New("redfish: replacement target is not a local path")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(data))
	if err != nil {
		return false, false, errors.New("redfish: could not prepare replacement request")
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var connected atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}))
	if e := ctx.Err(); e != nil {
		return false, false, e
	}
	unknown := func(label actionReceiptReason, reason error) (bool, bool, error) {
		if marker := ctx.Err(); marker != nil && !errors.Is(reason, marker) {
			reason = errors.Join(reason, marker)
		}
		return true, false, fmt.Errorf("%w: %w", certpush.ErrOutcomeUnknown, errors.Join(label, reason))
	}
	resp, err := client.Do(req)
	if err != nil {
		tr := client.Transport
		if tr == nil {
			tr = http.DefaultTransport
		}
		_, standard := tr.(*http.Transport)
		cause := safeFallbackFailure(err)
		if trust := safeFallbackTrustFailure(err); trust != nil {
			cause = trust
		}
		if !standard || connected.Load() {
			return unknown(actionTransport, cause)
		}
		return false, false, errors.Join(cause, ctx.Err())
	}
	defer resp.Body.Close()
	status := safeFallbackStatus(resp.StatusCode)
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode < 200 || resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429 || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		return unknown(actionStatus, status)
	}
	const limit = 4 << 20
	raw, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil || len(raw) > limit || (resp.ContentLength > 0 && int64(len(raw)) != resp.ContentLength) {
		if e != nil {
			return unknown(actionRead, safeFallbackFailure(e))
		}
		label := actionLength
		if len(raw) > limit {
			label = actionTooLarge
		}
		return unknown(label, errors.New("redfish: replacement receipt incomplete or exceeded size limit"))
	}
	trim := bytes.TrimSpace(raw)
	media := strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]))
	jsonHint := media == "application/json" || strings.HasSuffix(media, "+json") || (len(trim) > 0 && (trim[0] == '{' || trim[0] == '['))
	if resp.StatusCode >= 400 {
		if jsonHint && !strictActionJSON(trim) {
			return unknown(actionJSON, status)
		}
		if len(trim) > 0 && (actionPositive(trim) || certificateResourceEvidence(trim)) {
			return unknown(actionContradictory, status)
		}
		want, _ := body["CertificateString"].(string)
		eligible := resp.StatusCode == 400 && jsonHint && exactFormatRefusal(trim, want)
		return true, eligible, status
	}
	if resp.StatusCode != 200 && resp.StatusCode != 204 && resp.StatusCode != 201 {
		return unknown(actionStatus, status)
	}
	if resp.StatusCode == 204 && len(trim) != 0 {
		return unknown(actionShape, status)
	}
	if len(trim) > 0 {
		if !strictActionJSON(trim) {
			return unknown(actionJSON, status)
		}
		if label := actionConfirmationReason(trim, resp.StatusCode); label != 0 {
			return unknown(label, status)
		}
	}
	return true, false, nil
}

func foldActionKey(k string) string {
	return strings.Map(func(r rune) rune {
		min := r
		for n := unicode.SimpleFold(r); n != r; n = unicode.SimpleFold(n) {
			if n < min {
				min = n
			}
		}
		return min
	}, k)
}
func strictActionJSON(raw []byte) bool {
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
		t, e := dec.Token()
		if e != nil {
			return false
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, e := dec.Token()
				s, ok := k.(string)
				if e != nil || !ok {
					return false
				}
				s = foldActionKey(s)
				if seen[s] || !walk(depth+1) {
					return false
				}
				seen[s] = true
			}
			end, e := dec.Token()
			return e == nil && end == json.Delim('}')
		case json.Delim('['):
			for dec.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			end, e := dec.Token()
			return e == nil && end == json.Delim(']')
		default:
			_, delim := t.(json.Delim)
			return !delim
		}
	}
	if !walk(0) {
		return false
	}
	_, e := dec.Token()
	return e == io.EOF
}

func baseMessageID(raw json.RawMessage, kind string) bool {
	var id string
	if json.Unmarshal(raw, &id) != nil {
		return false
	}
	parts := strings.Split(id, ".")
	if len(parts) != 4 || parts[0] != "Base" || parts[3] != kind {
		return false
	}
	for _, v := range parts[1:3] {
		if v == "" {
			return false
		}
		for _, c := range v {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

func exactFormatRefusal(raw []byte, want string) bool {
	if !strictActionJSON(raw) {
		return false
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil || len(root) != 1 {
		return false
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(root["error"], &envelope) != nil {
		return false
	}
	if !validActionMessage(envelope["message"], true) || (!baseMessageID(envelope["code"], "GeneralError") && !baseMessageID(envelope["code"], "ActionParameterValueFormatError")) {
		return false
	}
	for k := range envelope {
		switch k {
		case "code", "message", "@Message.ExtendedInfo":
		default:
			return false
		}
	}
	var msgs []map[string]json.RawMessage
	if json.Unmarshal(envelope["@Message.ExtendedInfo"], &msgs) != nil || len(msgs) != 1 {
		return false
	}
	m := msgs[0]
	if !validActionMessageFields(m) {
		return false
	}
	if !baseMessageID(m["MessageId"], "ActionParameterValueFormatError") {
		return false
	}
	var args []string
	if json.Unmarshal(m["MessageArgs"], &args) != nil || len(args) != 3 || args[0] != want || args[1] != "CertificateString" || (args[2] != "ReplaceCertificate" && args[2] != "CertificateService.ReplaceCertificate") {
		return false
	}
	for k := range m {
		switch k {
		case "MessageId", "MessageArgs", "Message", "Resolution", "@odata.type", "RelatedProperties":
		case "Severity", "MessageSeverity":
			var x string
			if json.Unmarshal(m[k], &x) != nil || x != "Warning" {
				return false
			}
		default:
			return false
		}
	}
	return !actionPositive(raw)
}

// Redfish successful actions may use a top-level error object with the
// standardized Base.Success or NoOperation message. Never treat arbitrary
// error/status content as a successful receipt.
func successfulMessageID(raw json.RawMessage, status int) bool {
	return baseMessageID(raw, "Success") || baseMessageID(raw, "NoOperation") || status == http.StatusCreated && baseMessageID(raw, "Created")
}

// Standard error.message is required; optional extended message fields
// have documented types. Validate only shape, never interpret or expose
// potentially identifying diagnostic prose.
// https://redfish.dmtf.org/schemas/v1/redfish-error.v1_0_0.json
// https://redfish.dmtf.org/schemas/v1/Message.v1_1_1.json
func validActionMessage(raw json.RawMessage, required bool) bool {
	if len(raw) == 0 {
		return !required
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return !required
	}
	var s string
	return json.Unmarshal(raw, &s) == nil && (!required || strings.TrimSpace(s) != "")
}
func validActionMessageFields(m map[string]json.RawMessage) bool {
	for _, k := range []string{"Message", "Resolution"} {
		if !validActionMessage(m[k], false) {
			return false
		}
	}
	if v := m["@odata.type"]; v != nil && !validActionMessage(v, true) {
		return false
	}
	if v := m["MessageArgs"]; v != nil {
		var args []json.RawMessage
		if json.Unmarshal(v, &args) != nil || args == nil {
			return false
		}
		for _, arg := range args {
			// Empty string arguments are valid strings, but null and
			// other JSON types cannot acknowledge a successful action.
			var value string
			if bytes.Equal(bytes.TrimSpace(arg), []byte("null")) || json.Unmarshal(arg, &value) != nil {
				return false
			}
		}
	}
	if v := m["RelatedProperties"]; v != nil {
		var props []json.RawMessage
		if json.Unmarshal(v, &props) != nil || props == nil {
			return false
		}
		for _, p := range props {
			if !validActionMessage(p, true) {
				return false
			}
		}
	}
	return true
}

// actionReceiptReason is a closed set of our own diagnostic labels. It
// never retains response text, certificate contents or device identifiers.
type actionReceiptReason uint8

const (
	actionTransport actionReceiptReason = iota + 1
	actionStatus
	actionRead
	actionTooLarge
	actionLength
	actionJSON
	actionShape
	actionTopLevelInfo
	actionCode
	actionMessageID
	actionFields
	actionSeverity
	actionContradictory
)

func (r actionReceiptReason) CIReason() string {
	switch r {
	case actionTransport:
		return "transport-interrupted"
	case actionStatus:
		return "status-field"
	case actionRead:
		return "body-read-failed"
	case actionTooLarge:
		return "body-too-large"
	case actionLength:
		return "body-length-mismatch"
	case actionJSON:
		return "invalid-json"
	case actionShape:
		return "outer-shape"
	case actionTopLevelInfo:
		return "action-top-level-info"
	case actionCode:
		return "action-code"
	case actionMessageID:
		return "action-message-id"
	case actionFields:
		return "metadata-invalid"
	case actionSeverity:
		return "action-severity"
	case actionContradictory:
		return "contradictory-refusal"
	default:
		return ""
	}
}
func (r actionReceiptReason) Error() string {
	if label := r.CIReason(); label != "" {
		return "redfish: replacement receipt: " + label
	}
	return "redfish: replacement receipt unconfirmed"
}
func (r actionReceiptReason) SafeError() string { return r.Error() }

// A complete strict JSON object on an accepted action status is a receipt,
// not a claim of the certificate now served. The owner-approved policy does
// not interpret optional resource identity or certificate metadata. Retain
// negative evidence in recognized action fields and error envelopes.
func actionConfirmationReason(raw []byte, status int) actionReceiptReason {
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil || root == nil {
		return actionShape
	}
	// Prefer the explicit top-level error diagnostic when a receipt also
	// has action annotations, independent of the map iteration order.
	for k, v := range root {
		if !strings.EqualFold(k, "error") {
			continue
		}
		var envelope map[string]json.RawMessage
		if json.Unmarshal(v, &envelope) != nil || envelope == nil {
			return actionShape
		}
		if reason := actionEnvelopeReason(envelope, status, false); reason != 0 {
			return reason
		}
		if actionNegative(envelope) {
			return actionContradictory
		}
	}
	for k, v := range root {
		if strings.HasSuffix(foldActionKey(k), foldActionKey("@Message.ExtendedInfo")) {
			if reason := actionInfoReason(v, status, false); reason != 0 {
				return actionTopLevelInfo
			}
		}
	}
	if actionNegative(root) {
		return actionContradictory
	}
	return 0
}

// Only explicitly negative action flags/numeric status values contradict a
// receipt. A resource Status object or other optional metadata is not a
// statement that an action failed.
func actionNegative(obj map[string]json.RawMessage) bool {
	for k, v := range obj {
		switch foldActionKey(k) {
		case foldActionKey("success"):
			if bytes.Equal(bytes.TrimSpace(v), []byte("false")) {
				return true
			}
		case foldActionKey("status"), foldActionKey("http_status"), foldActionKey("httpstatus"), foldActionKey("status_code"), foldActionKey("statuscode"):
			// Only a numeric JSON value is action status evidence, not a
			// resource Status object or string. Non-success and ambiguous
			// fractional numeric status codes are negative evidence.
			number := bytes.TrimSpace(v)
			if len(number) > 0 && (number[0] == '-' || number[0] >= '0' && number[0] <= '9') && !successfulNumericStatus(string(number)) {
				return true
			}
		}
	}
	return false
}

// successfulNumericStatus accepts only an exact integer from 200 to 299,
// including equivalent decimal and exponent forms. The caller has already
// checked strict JSON syntax. Compare normalized decimal digits instead of
// rounding to float64 or expanding arbitrarily large exponents.
func successfulNumericStatus(number string) bool {
	if strings.HasPrefix(number, "-") {
		return false
	}
	var exponent int64
	if at := strings.IndexAny(number, "eE"); at >= 0 {
		var err error
		exponent, err = strconv.ParseInt(number[at+1:], 10, 64)
		number = number[:at]
		// An exponent outside this bound cannot produce a three-digit
		// integer from this mantissa. Reject before integer arithmetic.
		if err != nil || exponent < -int64(len(number)+3) || exponent > int64(len(number)+3) {
			return false
		}
	}
	integer, fraction, _ := strings.Cut(number, ".")
	digits := integer + fraction
	leading := strings.TrimLeft(digits, "0")
	point := int64(len(integer)-len(digits)+len(leading)) + exponent
	significant := strings.TrimRight(leading, "0")
	return point == 3 && len(significant) > 0 && len(significant) <= 3 && significant[0] == '2'
}

// Normalize only the recognized fields for the liberal successful receipt
// parser. strictActionJSON has already rejected case-conflicting duplicates.
// The prior strict non-2xx positive-evidence matcher is not normalized.
func canonicalActionFields(obj map[string]json.RawMessage, fields ...string) map[string]json.RawMessage {
	result := make(map[string]json.RawMessage, len(obj))
	for k, v := range obj {
		for _, known := range fields {
			if strings.EqualFold(k, known) {
				k = known
				break
			}
		}
		result[k] = v
	}
	return result
}

// Keep the prior positive-evidence matcher for non-2xx responses separate
// from the owner-approved receipt acceptance. A generic object must not
// become proof of contradictory positive evidence or alter the exact format
// refusal which alone permits the pre-existing corrected retry.
func confirmedAction(raw []byte, status int) bool {
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil || root == nil {
		return false
	}
	if len(root) == 0 {
		return true
	}
	if len(root) != 1 {
		return false
	}
	var envelope map[string]json.RawMessage
	return json.Unmarshal(root["error"], &envelope) == nil && envelope != nil && actionEnvelopeReason(envelope, status, true) == 0
}

func actionEnvelopeReason(envelope map[string]json.RawMessage, status int, strictKeys bool) actionReceiptReason {
	if !strictKeys {
		envelope = canonicalActionFields(envelope, "code", "message", "@Message.ExtendedInfo")
	}
	if !successfulMessageID(envelope["code"], status) {
		return actionCode
	}
	if !validActionMessage(envelope["message"], true) {
		return actionFields
	}
	if strictKeys {
		for k := range envelope {
			switch k {
			case "code", "message", "@Message.ExtendedInfo":
			default:
				return actionShape
			}
		}
	}
	for k, v := range envelope {
		if strings.EqualFold(k, "@Message.ExtendedInfo") {
			if reason := actionInfoReason(v, status, strictKeys); reason != 0 {
				return reason
			}
		}
	}
	return 0
}

func actionInfoReason(v json.RawMessage, status int, strictKeys bool) actionReceiptReason {
	var infos []map[string]json.RawMessage
	if json.Unmarshal(v, &infos) != nil || len(infos) == 0 {
		return actionShape
	}
	for _, m := range infos {
		if !strictKeys {
			m = canonicalActionFields(m, "@odata.type", "MessageId", "Message", "MessageArgs", "Severity", "MessageSeverity", "Resolution", "RelatedProperties")
			if actionNegative(m) {
				return actionContradictory
			}
		}
		if !validActionMessageFields(m) {
			return actionFields
		}
		if strictKeys {
			for k := range m {
				switch k {
				case "@odata.type", "MessageId", "Message", "MessageArgs", "Severity", "MessageSeverity", "Resolution", "RelatedProperties":
				default:
					return actionShape
				}
			}
		}
		if !successfulMessageID(m["MessageId"], status) {
			return actionMessageID
		}
		for k, v := range m {
			if strings.EqualFold(k, "Severity") || strings.EqualFold(k, "MessageSeverity") {
				var value string
				if json.Unmarshal(v, &value) != nil || value != "OK" {
					return actionSeverity
				}
			}
		}
	}
	return 0
}

func actionPositive(raw []byte) bool {
	if (confirmedAction(raw, 200) || confirmedAction(raw, 201)) && len(bytes.TrimSpace(raw)) > 2 {
		return true
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return false
	}
	var scan func(any) bool
	scan = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				switch strings.ToLower(k) {
				case "success":
					if c == true {
						return true
					}
				case "code", "messageid":
					if id, ok := c.(string); ok && (strings.HasSuffix(id, ".Success") || strings.HasSuffix(id, ".NoOperation") || strings.HasSuffix(id, ".Created")) {
						return true
					}
				case "status", "http_status", "httpstatus", "status_code", "statuscode":
					if n, ok := c.(json.Number); ok {
						num, e := n.Int64()
						if e == nil && num >= 200 && num < 300 {
							return true
						}
					}
				}
				if scan(c) {
					return true
				}
			}
		case []any:
			for _, c := range x {
				if scan(c) {
					return true
				}
			}
		}
		return false
	}
	return scan(v)
}

// fallbackAttemptError contains only our own diagnostic text and already
// sanitized causes. SafeError keeps both attempt diagnostics when legoflow
// persists devmsg.Safe, without introducing the initial status into the
// authoritative error chain after the fallback was dispatched.
type fallbackAttemptError struct {
	message string
	cause   error
}

func (e *fallbackAttemptError) Error() string     { return e.message }
func (e *fallbackAttemptError) SafeError() string { return e.message }
func (e *fallbackAttemptError) Unwrap() error     { return e.cause }

func fallbackDiagnostic(attempted bool, reason error) error {
	label := "leaf alone"
	cause := reason
	if !attempted {
		label += " not sent"
		cause = errors.Join(safeFallbackStatus(http.StatusBadRequest), reason)
	}
	return &fallbackAttemptError{
		message: fmt.Sprintf("redfish: replace certificate: redfish: POST: HTTP 400 (%s: %s)", label, reason),
		cause:   cause,
	}
}

func safeFallbackStatus(code int) *httpError {
	message := fmt.Sprintf("redfish: POST: HTTP %d", code)
	return &httpError{status: code, msg: message, safe: message}
}

func safeFallbackFailure(err error) error {
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return errors.New("redfish: leaf replacement request or response was interrupted")
}

// A caller's TLS verification callbacks can return x509 errors directly
// rather than a tls.CertificateVerificationError. Keep these definite,
// with sanitized concrete types (no original certificates or nested errors).
func safeFallbackTrustFailure(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: errors.New("TLS certificate verification failed")}
	}
	if _, ok := fallbackTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		// HostnameError.Error dereferences its certificate. Use an empty
		// certificate rather than retaining any of the device's names.
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := fallbackTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := fallbackTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := fallbackTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := fallbackTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := fallbackTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := fallbackTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

// Standard x509 verification errors are values; custom transports can
// also return pointers to them. Match either form through wrapping.
func fallbackTrustAs[T error, P interface {
	*T
	error
}](err error) (T, bool) {
	var value T
	if errors.As(err, &value) {
		return value, true
	}
	var pointer P
	if errors.As(err, &pointer) && pointer != nil {
		return *pointer, true
	}
	return value, false
}
