package bigip

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// The transaction has already installed the SSL objects. A subsequent
// refusal, interruption or uncertain response cannot establish that the
// entire install failed before applying. Do not retry or roll back a write.
func postCommitFailure(ctx context.Context, phase string, cause error, left []string) error {
	return devmsg.OutcomeUnknown("bigip: new key and certificate objects are in place, but "+phase+
		" was not confirmed; inspect the running and saved configuration before retrying"+leftSuffix(left),
		errors.Join(safePostCommitCause(cause), ctx.Err()))
}

// Profile lookups establish what a later PATCH will change. A redirect
// must not substitute another resource (even at the same origin).
func (d *Device) profileRead(ctx context.Context, path string, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.base.String()+path, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Accept", "application/json")
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	data, err := readPostCommitReply(&client, req)
	if err != nil {
		return err
	}
	// Decoding the response is required; an empty body is not a profile.
	if len(data) == 0 || !postCommitReceipt(data) {
		return &httpx.StatusError{Code: http.StatusOK}
	}
	return json.Unmarshal(data, out)
}

// postCommitWrite sends a single synchronous iControl REST mutation.
// 200 OK is the ordinary successful synchronous response. 201 indicates
// resource creation and 202 acceptance for later processing, not confirmation
// of these update/save operations.
// https://www.rfc-editor.org/rfc/rfc9110.html#name-successful-2xx
// Preserve the status-only and JSON resource forms accepted on the existing
// success path, without inventing a required profile/save response field.
// An explicit contradiction or incomplete receipt is not confirmation.
func (d *Device) postCommitWrite(ctx context.Context, method, path string, body any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, d.base.String()+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// No redirect, including same-origin ones, and no replayable body.
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	data, err := readPostCommitReply(&client, req)
	if err != nil {
		return err
	}
	if !postCommitReceipt(data) {
		return &httpx.StatusError{Code: http.StatusOK}
	}
	return nil
}

func readPostCommitReply(client *http.Client, req *http.Request) ([]byte, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	status := &httpx.StatusError{Code: resp.StatusCode}
	const maxReply = 8 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return nil, errors.Join(status, err)
	}
	if len(data) > maxReply || (resp.ContentLength > 0 && int64(len(data)) != resp.ContentLength) ||
		resp.StatusCode != http.StatusOK {
		return nil, status
	}
	return data, nil
}

// iControl REST documents a numeric HTTP code, message and error stack
// in its error response. If such fields contradict a nominal HTTP success,
// fail closed. Resource objects need not have these fields. Reject
// duplicate keys (including case variants of the recognized fields).
func postCommitReceipt(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return false
		}
		name = strings.ToLower(name)
		if seen[name] {
			return false
		}
		seen[name] = true
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return false
		}
		switch name {
		case "code":
			var code *int
			if json.Unmarshal(raw, &code) != nil || code == nil || *code != http.StatusOK {
				return false
			}
		case "errorstack":
			var stack []json.RawMessage
			if json.Unmarshal(raw, &stack) != nil || stack == nil || len(stack) != 0 {
				return false
			}
		case "apierror":
			var code *int
			if json.Unmarshal(raw, &code) != nil || code == nil || *code != 0 {
				return false
			}
		case "state":
			// If a state is supplied, require the same documented
			// terminal COMPLETED state used for the transaction. There
			// is no requirement to supply a state on synchronous replies.
			var state *string
			if json.Unmarshal(raw, &state) != nil || state == nil || *state != "COMPLETED" {
				return false
			}
		case "certkeychain":
			// A later profile PATCH preserves these entries. Duplicate
			// nested fields could silently select the wrong key or slot.
			if !uniqueProfileFields(json.NewDecoder(bytes.NewReader(raw))) {
				return false
			}
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return false
	}
	// The presence of an error-envelope field without its HTTP code is
	// ambiguous, not an operation receipt.
	return json.Valid(data) && (!(seen["errorstack"] || seen["apierror"]) || seen["code"])
}

// uniqueProfileFields walks a JSON value, rejecting duplicate or
// case-conflicting names in every object without retaining its fields.
func uniqueProfileFields(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[strings.ToLower(name)] {
				return false
			}
			seen[strings.ToLower(name)] = true
			if !uniqueProfileFields(dec) {
				return false
			}
		}
		tok, err = dec.Token()
		return err == nil && tok == json.Delim('}')
	case json.Delim('['):
		for dec.More() {
			if !uniqueProfileFields(dec) {
				return false
			}
		}
		tok, err = dec.Token()
		return err == nil && tok == json.Delim(']')
	default:
		// Scalar token, including null. The typed profile decoder
		// validates the expected array/entry shape separately.
		return true
	}
}

// Keep only the typed facts needed to diagnose the partial install; do
// not expose a raw response, URL, host, certificate or arbitrary error
// through Error or Unwrap. A profile read may itself carry private values.
func safePostCommitCause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	var status *httpx.StatusError
	if errors.As(err, &status) && status != nil {
		facts = append(facts, &httpx.StatusError{Code: status.Code})
	}
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded,
		io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE, http.ErrSchemeMismatch} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var trust *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	switch {
	case errors.As(err, &trust):
		// Preserve the verification category, not the peer's chain.
		var detail error = devmsg.Own("TLS certificate verification failed")
		switch {
		case errors.As(err, &unknown):
			detail = x509.UnknownAuthorityError{}
		case errors.As(err, &invalid):
			detail = x509.CertificateInvalidError{Reason: invalid.Reason}
		case errors.As(err, &host):
			detail = x509.HostnameError{Certificate: &x509.Certificate{}}
		}
		facts = append(facts, &tls.CertificateVerificationError{Err: detail})
	case errors.As(err, &unknown):
		facts = append(facts, x509.UnknownAuthorityError{})
	case errors.As(err, &invalid):
		facts = append(facts, x509.CertificateInvalidError{Reason: invalid.Reason})
	case errors.As(err, &host):
		facts = append(facts, x509.HostnameError{Certificate: &x509.Certificate{}})
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, context.DeadlineExceeded)
	}
	if len(facts) == 0 {
		return devmsg.Own("operation did not complete")
	}
	return errors.Join(facts...)
}
