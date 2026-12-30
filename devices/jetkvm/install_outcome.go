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
	"strings"
	"unicode/utf8"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

// setTLSState is a JSON-RPC write; the public API lists it but does not
// specify a result payload. Preserve the existing complete correlated
// result acknowledgement (including null), not invented state validation.
// https://github.com/jetkvm/kvm/blob/release/0.5.12/API.md
// https://github.com/jetkvm/kvm/blob/dev/API.md
// https://www.jsonrpc.org/specification
func (d *Device) installOutcome(ctx context.Context, req *http.Request) error {
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if err := ctx.Err(); err != nil {
		return err
	}
	unknown := func(reason error) error {
		if marker := ctx.Err(); marker != nil && !errors.Is(reason, marker) {
			reason = errors.Join(reason, marker)
		}
		return fmt.Errorf("jetkvm: TLS state change not confirmed: %w: %w", certpush.ErrOutcomeUnknown, reason)
	}
	resp, err := client.Do(req)
	if err != nil {
		if trust := safeInstallTrustFailure(err); trust != nil {
			return fmt.Errorf("jetkvm: HTTPS API request failed; check server trust: %w", trust)
		}
		return unknown(safeInstallFailure(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout {
			return fmt.Errorf("jetkvm: TLS state request failed (%w)", status)
		}
		return unknown(status)
	}
	const maxReply = 64 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return unknown(safeInstallFailure(err))
	}
	if len(b) > maxReply {
		return unknown(errors.New("jetkvm: invalid JSON-RPC response (size limit exceeded)"))
	}
	reply, valid := rpcObject(b, "jsonrpc", "id", "result", "error")
	if !valid {
		return unknown(errors.New("jetkvm: invalid JSON-RPC response"))
	}
	var version string
	var id int
	if json.Unmarshal(reply["jsonrpc"], &version) != nil || version != "2.0" || json.Unmarshal(reply["id"], &id) != nil || id != 1 {
		return unknown(errors.New("jetkvm: invalid JSON-RPC response"))
	}
	result, hasResult := reply["result"]
	errRaw, hasError := reply["error"]
	if hasResult && hasError {
		return unknown(errors.New("jetkvm: invalid JSON-RPC response (conflicting result and error)"))
	}
	if hasError {
		fields, valid := rpcObject(errRaw, "code", "message", "data")
		var code *int
		var message *string
		if !valid || json.Unmarshal(fields["code"], &code) != nil || code == nil ||
			json.Unmarshal(fields["message"], &message) != nil || message == nil {
			return unknown(errors.New("jetkvm: invalid JSON-RPC response (malformed error)"))
		}
		return rpcRefusal{code: *code}
	}
	if !hasResult || len(result) == 0 {
		return unknown(errors.New("jetkvm: missing JSON-RPC result"))
	}
	return nil
}

// Reject duplicate response members rather than silently accepting the
// last value. JSON-RPC names are case-sensitive; aliases that encoding/json
// would fold (even Unicode simple-fold aliases) cannot supply evidence.
func rpcObject(data []byte, significant ...string) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return nil, false
		}
		for _, name := range significant {
			if key != name && strings.EqualFold(key, name) {
				return nil, false
			}
		}
		if _, exists := fields[key]; exists {
			return nil, false
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return nil, false
		}
		fields[key] = raw
	}
	return fields, true
}

type rpcRefusal struct{ code int }

func (r rpcRefusal) Error() string {
	return fmt.Sprintf("jetkvm: TLS state rejected (JSON-RPC code %d)", r.code)
}
func (r rpcRefusal) SafeError() string { return r.Error() }
func (rpcRefusal) DeviceRefused()      {}

func safeInstallFailure(err error) error {
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return errors.New("jetkvm: HTTPS API request or response was interrupted")
}

// A caller's TLS verification callbacks can return x509 errors directly
// rather than a tls.CertificateVerificationError. Keep these definite,
// with sanitized concrete types (no original certificates or nested errors).
func safeInstallTrustFailure(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: errors.New("TLS certificate verification failed")}
	}
	if _, ok := installTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		// HostnameError.Error dereferences its certificate. Use an empty
		// certificate rather than retaining any of the device's names.
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := installTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := installTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := installTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := installTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := installTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := installTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

// Standard x509 verification errors are values; custom transports can
// also return pointers to them. Match either form through wrapping.
func installTrustAs[T error, P interface {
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
