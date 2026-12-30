package shelly

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
)

// Fixed diagnostics only: keep enough structure for callers to distinguish
// a refusal from an in-flight change without retaining device text.
type rpcOutcome struct {
	reason string
	cause  error
}

func (e *rpcOutcome) Error() string     { return e.reason }
func (e *rpcOutcome) SafeError() string { return e.reason }
func (e *rpcOutcome) Unwrap() error     { return e.cause }

func uncertainRPC(ctx context.Context, reason string, cause error) error {
	return &rpcOutcome{
		reason: reason + "; the device may have changed; check its state before retrying or rebooting",
		cause:  errors.Join(certpush.ErrOutcomeUnknown, cause, ctx.Err()),
	}
}

// The documented Reboot result is null; retain support for the empty
// object used by existing clients and tests. Other results are ambiguous.
// https://shelly-api-docs.shelly.cloud/gen2/ComponentsAndServices/Shelly/#shellyreboot
func validRebootResult(raw json.RawMessage) bool {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return true
	}
	var object map[string]json.RawMessage
	return json.Unmarshal(raw, &object) == nil && object != nil && len(object) == 0
}

// The built-in TLS transport verifies the peer before sending HTTP. Never
// keep the original verification error or its certificate/name fields.
func safeRPCTrustFailure(err error) error {
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
	}
	var host x509.HostnameError
	if errors.As(err, &host) {
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return x509.UnknownAuthorityError{}
	}
	return nil
}

func safeRPCTransportFailure(err error) error {
	if err == nil {
		return nil
	}
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return devmsg.Own("RPC transport failed")
}

// Check decision-bearing fields in the RPC envelope and its result/error
// objects before encoding/json can silently merge duplicate object fields
// or select their last value. EqualFold matches encoding/json's Unicode
// field matching; even differently spelled aliases must be unique.
func uniqueMutationRPCFields(raw []byte, method string) bool {
	envelope, ok := uniqueRPCFields(raw, "id", "result", "error")
	if !ok {
		return false
	}
	if result, present := envelope["result"]; present && method != "Shelly.Reboot" && bytes.HasPrefix(bytes.TrimSpace(result), []byte("{")) {
		if _, ok := uniqueRPCFields(result, "len", "restart_required"); !ok {
			return false
		}
	}
	if refusal, present := envelope["error"]; present && bytes.HasPrefix(bytes.TrimSpace(refusal), []byte("{")) {
		if _, ok := uniqueRPCFields(refusal, "code"); !ok {
			return false
		}
	}
	return true
}

// Scan one object without collapsing keys into a map before checking them.
// Unrecognized extensions cannot decide the mutation and remain compatible.
func uniqueRPCFields(raw []byte, fields ...string) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	seen := make(map[string]json.RawMessage, len(fields))
	for dec.More() {
		token, err := dec.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, false
		}
		for _, field := range fields {
			if !strings.EqualFold(name, field) {
				continue
			}
			if _, duplicate := seen[field]; duplicate {
				return nil, false
			}
			seen[field] = value
			break
		}
	}
	token, err = dec.Token()
	if err != nil || token != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return seen, true
}
