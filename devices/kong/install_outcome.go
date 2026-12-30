package kong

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

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// Only POST create and PATCH update use this boundary; SNI lookups and
// ownership validation continue through the existing read path.
// https://developer.konghq.com/gateway/entities/certificate/
// https://developer.konghq.com/admin-api/
func (d *Device) mutateCertificate(ctx context.Context, method, path, step string, payload upload) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return devmsg.Own(step + ": could not encode request")
	}
	req, err := http.NewRequestWithContext(ctx, method, d.base.String()+"/certificates"+path, bytes.NewReader(data))
	if err != nil {
		return devmsg.Own(step + ": could not prepare request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if d.adminToken != "" {
		req.Header.Set("Kong-Admin-Token", d.adminToken)
	}
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if err := ctx.Err(); err != nil {
		return devmsg.Wrap(step, err)
	}
	unknown := func(reason error) error {
		if marker := ctx.Err(); marker != nil && !errors.Is(reason, marker) {
			reason = errors.Join(reason, marker)
		}
		return devmsg.Wrap(step+" not confirmed; inspect the SNI bindings before retrying", mutationUnknown{reason: reason})
	}
	resp, err := client.Do(req)
	if err != nil {
		if trust := safeMutationTrustFailure(err); trust != nil {
			return devmsg.Wrap(step, trust)
		}
		return unknown(safeMutationFailure(err))
	}
	defer resp.Body.Close()
	// The normal synchronous acknowledgements are 201 for creation and
	// 200 for update. PATCH can also return 204 with no content (RFC 5789).
	// No response body semantics or proof of a served leaf are inferred.
	// https://www.rfc-editor.org/rfc/rfc5789#section-2.1
	success := method == http.MethodPost && resp.StatusCode == http.StatusCreated ||
		method == http.MethodPatch && (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent)
	status := &httpx.StatusError{Code: resp.StatusCode}
	if !success {
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout {
			return devmsg.Wrap(step, status)
		}
		return unknown(status)
	}
	const maxReply = 8 << 20
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return unknown(errors.Join(status, safeMutationFailure(err)))
	}
	if n > maxReply {
		return unknown(errors.Join(status, devmsg.Own("certificate mutation reply exceeded the size limit")))
	}
	// Real transports detect premature EOF for framed replies, but a
	// supplied transport can return clean EOF despite a declared length.
	// Keep zero-valued lengths compatible with existing synthetic clients.
	if (resp.ContentLength > 0 && n != resp.ContentLength) ||
		(resp.StatusCode == http.StatusNoContent && n != 0) {
		return unknown(errors.Join(status, devmsg.Own("certificate mutation reply did not match its response framing")))
	}
	return nil
}

// All reasons retained here have already been sanitized. Keep the same
// diagnostic in the persisted safe summary without turning the unknown
// sentinel into the generic device refusal wording.
type mutationUnknown struct{ reason error }

func (e mutationUnknown) Error() string {
	return fmt.Sprintf("%s: %s", certpush.ErrOutcomeUnknown, e.reason)
}
func (e mutationUnknown) SafeError() string { return e.Error() }
func (e mutationUnknown) Unwrap() []error   { return []error{certpush.ErrOutcomeUnknown, e.reason} }

func safeMutationFailure(err error) error {
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return errors.New("kong: certificate mutation request or response was interrupted")
}

// A caller's TLS verification callbacks can return x509 errors directly
// rather than a tls.CertificateVerificationError. Keep these definite,
// with sanitized concrete types (no original certificates or nested errors).
func safeMutationTrustFailure(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: errors.New("TLS certificate verification failed")}
	}
	if _, ok := mutationTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		// HostnameError.Error dereferences its certificate. Use an empty
		// certificate rather than retaining any of the device's names.
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := mutationTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := mutationTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := mutationTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := mutationTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := mutationTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := mutationTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

// Standard x509 verification errors are values; custom transports can
// also return pointers to them. Match either form through wrapping.
func mutationTrustAs[T error, P interface {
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
