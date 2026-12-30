package pfsense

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
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// The WebGUI settings PATCH changes sslcertref and can restart the server
// that is answering. It is not safe to replay an interrupted request.
// https://pfrest.org/php-docs/classes/RESTAPI-Endpoints-SystemWebGUISettingsEndpoint.html
// https://docs.pfrest.org/ansible-collection-pfsense/collections/pfrest/pfsense/system_webgui_settings_module.html
func (d *Device) bindWebGUI(ctx context.Context, ref string) (error, bool) {
	const step = "pfsense: select certificate for the web GUI"
	data, err := json.Marshal(map[string]string{"sslcertref": ref})
	if err != nil {
		return devmsg.Own(step + ": could not encode binding request"), false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, d.base.String()+"/api/v2/system/webgui/settings", bytes.NewReader(data))
	if err != nil {
		return devmsg.Own(step + ": could not prepare binding request"), false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-Key", d.cfg.APIKey)
	if err := ctx.Err(); err != nil {
		return devmsg.Upload(step, err), false
	}
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req.GetBody = nil
	unknown := func(reason error, probe bool) (error, bool) {
		if marker := ctx.Err(); marker != nil && !errors.Is(reason, marker) {
			reason = errors.Join(reason, marker)
		}
		return devmsg.Wrap(step+" was not confirmed; check the served certificate before retrying", fmt.Errorf("%w: %w", certpush.ErrOutcomeUnknown, reason)), probe
	}
	resp, err := client.Do(req)
	if err != nil {
		// A TLS verification failure precedes the write. Do not treat it
		// as an invitation to confirm via the unauthenticated leaf probe.
		if trust := safeBindingTrustFailure(err); trust != nil {
			return devmsg.Upload(step, trust), false
		}
		// Unknown transport failures can occur before dispatch (e.g.
		// DNS or an opaque callback refusal). Retain unknown, but only
		// attempt readback for the established drop/timeout evidence.
		var ne net.Error
		var dns *net.DNSError
		var op *net.OpError
		beforeSend := errors.As(err, &dns) || (errors.As(err, &op) && op.Op == "dial")
		probe := !beforeSend && (httpx.ConnectionDropped(err) || errors.Is(err, context.DeadlineExceeded) ||
			(errors.As(err, &ne) && ne.Timeout()))
		return unknown(safeBindingFailure(err), probe)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode < 200 || resp.StatusCode >= 500 {
			return unknown(status, true)
		}
		return devmsg.Upload(step, status), false
	}
	// Preserve the existing interpretation of a complete 2xx, including
	// empty responses. Do not infer a required response envelope. An
	// interrupted or over-limit body, however, is not a complete reply.
	const maxReply = 8 << 20
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return unknown(safeBindingFailure(err), true)
	}
	if n > maxReply {
		return unknown(devmsg.Own("WebGUI binding answer exceeded the size limit"), true)
	}
	return nil, false
}

// A caller's TLS verification callbacks can return x509 errors directly
// rather than a tls.CertificateVerificationError. Keep these definite,
// with sanitized concrete types (no original certificates or nested errors).
func safeBindingTrustFailure(err error) error {
	var tlsTrust *tls.CertificateVerificationError
	if errors.As(err, &tlsTrust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
	}
	if _, ok := bindingTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		// HostnameError.Error dereferences its certificate. Use an empty
		// certificate rather than retaining any of the device's names.
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := bindingTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := bindingTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := bindingTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := bindingTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := bindingTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := bindingTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

// Standard x509 verification errors are values; custom transports can
// also return pointers to them. Match either form through wrapping.
func bindingTrustAs[T error, P interface {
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
func safeBindingFailure(err error) error {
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
	return devmsg.Own("WebGUI binding response was interrupted")
}
