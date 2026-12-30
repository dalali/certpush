package avi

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
	"github.com/dalali/certpush/internal/httpx"
)

// Only the final portal PATCH has these outcome rules. The documented
// success reply is the SystemConfiguration object:
// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/systemconfiguration/patch/
func portalPatch(ctx context.Context, h *http.Client, req *http.Request, out any) error {
	const step = "avi: switch portal certificate"
	req.GetBody = nil
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	resp, err := h.Do(req)
	if err != nil {
		if trust := safePortalTrustFailure(err); trust != nil {
			return fmt.Errorf("%s: %w", step, trust)
		}
		return portalUnknown(ctx, safePortalFailure(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode >= 300 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout {
			return fmt.Errorf("%s returned %w", step, status)
		}
		return portalUnknown(ctx, status)
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return portalUnknown(ctx, safePortalFailure(err))
	}
	if len(data) > limit {
		return portalUnknown(ctx, errors.New("avi: portal update answer exceeded the size limit"))
	}
	if !uniquePortalJSON(data) || json.Unmarshal(data, out) != nil {
		return portalUnknown(ctx, errors.New("avi: invalid response for switch portal certificate"))
	}
	return nil
}

func portalUnknown(ctx context.Context, reason error) error {
	if marker := ctx.Err(); marker != nil && !errors.Is(reason, marker) {
		reason = errors.Join(reason, marker)
	}
	return fmt.Errorf("avi: staged certificate retained; check the portal binding before retrying: %w: %w", certpush.ErrOutcomeUnknown, reason)
}

// Do not accept a response whose repeated keys can conceal a different
// portal reference or changed sibling. Check the complete bounded JSON
// document, including nested objects compared later by sameObject.
func uniquePortalJSON(data []byte) bool {
	if !json.Valid(data) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func() bool
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				key, err := dec.Token()
				if err != nil {
					return false
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return false
				}
				seen[name] = true
				if !walk() {
					return false
				}
			}
			_, err = dec.Token()
			return err == nil
		case json.Delim('['):
			for dec.More() {
				if !walk() {
					return false
				}
			}
			_, err = dec.Token()
			return err == nil
		default:
			return true
		}
	}
	return walk()
}

func safePortalFailure(err error) error {
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return errors.New("avi: portal update request or response was interrupted")
}

// A caller's TLS verification callbacks can return x509 errors directly
// rather than a tls.CertificateVerificationError. Keep these definite,
// with sanitized concrete types (no original certificates or nested errors).
func safePortalTrustFailure(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: errors.New("TLS certificate verification failed")}
	}
	if _, ok := portalTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		// HostnameError.Error dereferences its certificate. Use an empty
		// certificate rather than retaining any of the device's names.
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := portalTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := portalTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := portalTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := portalTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := portalTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := portalTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

// Standard x509 verification errors are values; custom transports can
// also return pointers to them. Match either form through wrapping.
func portalTrustAs[T error, P interface {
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
