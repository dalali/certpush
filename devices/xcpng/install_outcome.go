package xcpng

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
	"os"
	"strings"
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

const installMethod = "host.install_server_certificate"
const installStep = "xcpng: " + installMethod

// Only the strict install parser can certify a correlated, explicit device
// refusal. Do not attach the marker to legacy call's looser error parser.
type installRefusal struct{ *xapiError }

func (e installRefusal) Unwrap() error { return e.xapiError }
func (installRefusal) DeviceRefused()  {}

// The certificate mutation has its own response boundary. Nothing after
// dispatch can be retried except an explicit XAPI rejection already handled
// by Install; lost or inconclusive replies must not replay the private key.
func (d *Device) installCertificate(ctx context.Context, args ...string) (error, bool) {
	data, err := json.Marshal(request{JSONRPC: "2.0", ID: 1, Method: installMethod, Params: args})
	if err != nil {
		return devmsg.Own(installStep + ": could not encode request"), false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint, bytes.NewReader(data))
	if err != nil {
		return devmsg.Own(installStep + ": could not prepare request"), false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.GetBody = nil
	if err := ctx.Err(); err != nil {
		return err, false
	}
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	unknown := func(cause error, probe bool) (error, bool) {
		if marker := ctx.Err(); marker != nil && !errors.Is(cause, marker) {
			cause = errors.Join(cause, marker)
		}
		return devmsg.Wrap(installStep+" was interrupted before confirmation; verify the target host certificate before retrying",
			fmt.Errorf("%w: %w", certpush.ErrOutcomeUnknown, cause)), probe
	}
	resp, err := client.Do(req)
	if err != nil {
		if trust := safeInstallTrustFailure(err); trust != nil {
			return devmsg.Upload(installStep, trust), false
		}
		// Opaque callback, DNS and dial errors can precede the send;
		// never confirm those via an unauthenticated leaf probe.
		var dns *net.DNSError
		var op *net.OpError
		var ne net.Error
		beforeSend := errors.As(err, &dns) || (errors.As(err, &op) && op.Op == "dial")
		probe := !beforeSend && (httpx.ConnectionDropped(err) || errors.Is(err, context.DeadlineExceeded) ||
			(errors.As(err, &ne) && ne.Timeout()))
		return unknown(safeInstallFailure(err), probe)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode < 200 || resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout {
			return unknown(status, true)
		}
		return devmsg.Upload(installStep, status), false
	}
	const maxReply = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return unknown(safeInstallFailure(err), true)
	}
	if len(body) > maxReply {
		return unknown(devmsg.Own("XAPI install reply exceeded size limit"), true)
	}
	if !json.Valid(body) {
		return unknown(devmsg.Own("invalid XAPI install reply"), true)
	}
	envelope, ok := uniqueInstallFields(body, "jsonrpc", "id", "result", "error")
	var version string
	var id int
	if !ok || json.Unmarshal(envelope["jsonrpc"], &version) != nil || version != "2.0" ||
		json.Unmarshal(envelope["id"], &id) != nil || id != 1 {
		return unknown(devmsg.Own("invalid or ambiguous JSON-RPC install reply"), true)
	}
	result, hasResult := envelope["result"]
	rpcError, hasError := envelope["error"]
	// XAPI documents a void return (empty string on the wire). Retain
	// the existing null success form and tolerate an explicit null error.
	// https://xapi-project.github.io/new-docs/xen-api/classes/host/index.html
	// https://xapi-project.github.io/new-docs/xen-api/wire-protocol/index.html
	if !hasError || bytes.Equal(rpcError, []byte("null")) {
		var value string
		if !hasResult || (json.Unmarshal(result, &value) != nil || value != "") {
			return unknown(devmsg.Own("missing or invalid XAPI install result"), true)
		}
		return nil, false
	}
	// JSON-RPC 2.0 errors and results are mutually exclusive. A malformed
	// rejection must never be allowed to trigger the not-valid-yet retry.
	if hasResult {
		return unknown(devmsg.Own("conflicting result and error in XAPI install reply"), true)
	}
	fields, ok := uniqueInstallFields(rpcError, "code", "message", "data")
	var code int
	var message string
	if !ok || json.Unmarshal(fields["code"], &code) != nil || code == 0 ||
		json.Unmarshal(fields["message"], &message) != nil || message == "" {
		return unknown(devmsg.Own("invalid or ambiguous XAPI install error"), true)
	}
	if data, present := fields["data"]; present {
		var values []json.RawMessage
		if json.Unmarshal(data, &values) != nil || values == nil {
			return unknown(devmsg.Own("invalid XAPI install error parameters"), true)
		}
		for _, raw := range values {
			var value string
			if bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &value) != nil {
				return unknown(devmsg.Own("invalid XAPI install error parameters"), true)
			}
		}
	}
	// JSON-RPC permits omission of data, but XAPI's documented error
	// shape includes an array of strings. Require that shape for the
	// one existing retry, not for reporting a definite structured refusal.
	retryable := message == "SERVER_CERTIFICATE_NOT_VALID_YET" && fields["data"] != nil
	if !knownXAPIErrors[message] {
		message = ""
	}
	return installRefusal{&xapiError{method: installMethod, name: message, retryable: retryable}}, false
}

// JSON-RPC member names are case sensitive. Reject duplicates of recognized
// fields, including case-folded aliases, rather than let decoding choose a
// new interpretation of an ambiguous mutation acknowledgement.
func uniqueInstallFields(data []byte, names ...string) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	found := make(map[string]json.RawMessage)
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		for _, name := range names {
			if strings.EqualFold(key, name) {
				if key != name || found[name] != nil {
					return nil, false
				}
				found[name] = value
				break
			}
		}
	}
	token, err = dec.Token()
	return found, err == nil && token == json.Delim('}')
}

// A caller's TLS verification callbacks can return x509 errors directly
// rather than a tls.CertificateVerificationError. Keep these definite,
// with sanitized concrete types (no original certificates or nested errors).
func safeInstallTrustFailure(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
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

// Keep only fixed transport markers; a raw error can expose the request URL
// or an arbitrary response from the device.
func safeInstallFailure(err error) error {
	for _, marker := range []error{
		context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded,
		io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED,
	} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return &net.DNSError{Err: "DNS lookup failed", IsTimeout: dns.IsTimeout, IsTemporary: dns.IsTemporary, IsNotFound: dns.IsNotFound}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return devmsg.Own("XAPI install response was interrupted")
}
