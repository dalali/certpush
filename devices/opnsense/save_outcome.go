package opnsense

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

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

// Only certificate add/set uses these save rules. The public API lists both
// as POST mutations and its tutorial documents a "saved" acknowledgement:
// https://docs.opnsense.org/development/api/core/trust.html
// https://docs.opnsense.org/development/how-tos/api.html
func (d *Device) saveCertificate(ctx context.Context, path string, body any) error {
	const step = "opnsense: save certificate"
	data, err := json.Marshal(body)
	if err != nil {
		return errors.New(step + ": could not encode request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+path, bytes.NewReader(data))
	if err != nil {
		return errors.New(step + ": could not prepare request")
	}
	req.SetBasicAuth(d.cfg.APIKey, d.cfg.APISecret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req.GetBody = nil
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	unknown := func(reason error) error {
		if marker := ctx.Err(); marker != nil && !errors.Is(reason, marker) {
			reason = errors.Join(reason, marker)
		}
		return fmt.Errorf("%s was not confirmed; inspect the certificate entry before retrying: %w: %w", step, certpush.ErrOutcomeUnknown, reason)
	}
	resp, err := client.Do(req)
	if err != nil {
		if trust := safeSaveTrustFailure(err); trust != nil {
			return fmt.Errorf("%s: %w", step, trust)
		}
		return unknown(safeSaveFailure(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode < 200 || resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout {
			return unknown(status)
		}
		return fmt.Errorf("%s: %w", step, status)
	}
	const maxReply = 8 << 20
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return unknown(safeSaveFailure(err))
	}
	if len(reply) > maxReply {
		return unknown(errors.New("certificate save answer exceeded the size limit"))
	}
	result, count, valid := saveAcknowledgement(reply)
	if !valid {
		return unknown(errors.New("invalid or ambiguous certificate save answer"))
	}
	if result == "saved" && count == 0 {
		return nil
	}
	// Preserve the existing explicit validation-refusal case. The public
	// endpoint list does not guarantee other result values represent refusal.
	if result == "failed" && count > 0 {
		return fmt.Errorf("%s: not saved (%d fields refused; the device's words are kept out of this message)", step, count)
	}
	return unknown(errors.New("certificate save answer did not confirm success or refusal"))
}

// Inspect the significant fields once; encoding/json alone accepts duplicate
// members (including aliases differing only in case) and merges objects.
// The existing response type allows arbitrary validation values; retain only
// their count, never device text.
func saveAcknowledgement(reply []byte) (result string, count int, valid bool) {
	if !json.Valid(reply) {
		return "", 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(reply))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", 0, false
	}
	seen := make(map[string]bool)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return "", 0, false
		}
		key, ok := tok.(string)
		if !ok {
			return "", 0, false
		}
		// Match the same Unicode simple-fold aliases as encoding/json.
		if strings.EqualFold(key, "result") {
			key = "result"
		} else if strings.EqualFold(key, "validations") {
			key = "validations"
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return "", 0, false
		}
		switch key {
		case "result", "validations":
			if seen[key] {
				return "", 0, false
			}
			seen[key] = true
		}
		switch key {
		case "result":
			if json.Unmarshal(raw, &result) != nil {
				return "", 0, false
			}
		case "validations":
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil {
				return "", 0, false
			}
			count = len(fields)
		}
	}
	return result, count, seen["result"] && result != ""
}

func safeSaveFailure(err error) error {
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return errors.New("certificate save request or response was interrupted")
}

// A caller's TLS verification callbacks can return x509 errors directly
// rather than a tls.CertificateVerificationError. Keep these definite,
// with sanitized concrete types (no original certificates or nested errors).
func safeSaveTrustFailure(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: errors.New("TLS certificate verification failed")}
	}
	if _, ok := saveTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		// HostnameError.Error dereferences its certificate. Use an empty
		// certificate rather than retaining any of the device's names.
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := saveTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := saveTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := saveTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := saveTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := saveTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := saveTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

// Standard x509 verification errors are values; custom transports can
// also return pointers to them. Match either form through wrapping.
func saveTrustAs[T error, P interface {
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
