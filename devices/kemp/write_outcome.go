package kemp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"golang.org/x/net/html/charset"
)

const maxWriteReceipt = 8 << 20

// Treat each certificate POST as a single dispatch. A synchronous XML
// receipt, rather than the HTTP status alone, confirms the upload.
// https://docs.progress.com/bundle/loadmaster-technical-note-restful-api-programmer-guide-ltsf/page/Add-a-Certificate.html
func (d *Device) writeCertificate(ctx context.Context, cmd string, req *http.Request) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	req.GetBody = nil
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		cause := safeKempTransport(err)
		_, standard := client.Transport.(*http.Transport)
		if client.Transport == nil {
			_, standard = http.DefaultTransport.(*http.Transport)
		}
		definite := standard && (safeKempTrust(err) != nil || kempDialFailure(err))
		return kempWriteFailure(ctx, cmd, 0, 0, "certificate upload request failed", cause, !definite)
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	// Explicit client refusal is an HTTP-level result. A timeout (408)
	// or server/gateway failure cannot prove that a write was rolled back.
	if status >= 400 && status < 500 && status != http.StatusRequestTimeout {
		message := "the LoadMaster refused it"
		if status == http.StatusUnauthorized {
			message = "the LoadMaster refused the login or API key"
		}
		return writeRefusal{kempWriteFailure(ctx, cmd, status, 0, message, nil, false)}
	}
	if status != http.StatusOK {
		return kempWriteFailure(ctx, cmd, status, 0, "unexpected upload response", nil, true)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxWriteReceipt+1))
	if err != nil {
		return kempWriteFailure(ctx, cmd, status, 0, "incomplete upload response", safeKempTransport(err), true)
	}
	if len(data) > maxWriteReceipt || (resp.ContentLength > 0 && int64(len(data)) != resp.ContentLength) {
		return kempWriteFailure(ctx, cmd, status, 0, "invalid upload response framing", nil, true)
	}
	receipt, valid := decodeWriteReceipt(data)
	if valid && receipt.stat == "200" && receipt.code == "ok" && receipt.success && !receipt.refusal {
		return nil
	}
	var appStatus int
	if valid {
		// The application's stat and the actual HTTP response are distinct.
		// Preserve only a bounded numeric value; raw attributes are untrusted.
		if n, e := strconv.Atoi(receipt.stat); e == nil && len(receipt.stat) == 3 && n >= 100 && n <= 599 {
			appStatus = n
		}
		// HTTP 200 with a different numeric XML status is contradictory
		// (the API documents the HTTP status reflecting the response code). Legacy
		// explicit failure without a stat is retained without replay.
		if !receipt.success && (receipt.code == "fail" || (receipt.code == "" && receipt.refusal)) &&
			receipt.stat == "" {
			return writeRefusal{kempWriteFailure(ctx, cmd, status, appStatus, "the LoadMaster refused it", nil, false)}
		}
	}
	return kempWriteFailure(ctx, cmd, status, appStatus, "the reply did not confirm the change", nil, true)
}

// Parse one unambiguous application receipt. The XML decoder's ordinary
// struct mapping accepts duplicated attributes or elements by overwriting
// previous values; that must not turn a contradictory result into success.
type writeReceipt struct {
	stat, code       string
	success, refusal bool
}

func (r *writeReceipt) UnmarshalXML(dec *xml.Decoder, root xml.StartElement) error {
	invalid := errors.New("invalid upload receipt")
	if root.Name.Local != "Response" || root.Name.Space != "" {
		return invalid
	}
	seen := map[string]bool{}
	for _, a := range root.Attr {
		if a.Name.Local != "stat" && a.Name.Local != "code" {
			continue
		}
		if a.Name.Space != "" || seen[a.Name.Local] {
			return invalid
		}
		seen[a.Name.Local] = true
		if a.Name.Local == "stat" {
			r.stat = a.Value
		} else {
			r.code = a.Value
		}
	}
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := t.(type) {
		case xml.EndElement:
			return nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return invalid
			}
		case xml.Comment:
		case xml.StartElement:
			if t.Name.Space != "" {
				return invalid
			}
			switch t.Name.Local {
			case "Success":
				if r.success {
					return invalid
				}
				r.success = true
			case "Error":
				if r.refusal {
					return invalid
				}
				r.refusal = true
			default:
				// An unexpected result structure is not proof of a write.
				return invalid
			}
			// A mutation receipt is text or an empty element, not another
			// nested result. Discard the text rather than retaining it.
			for {
				child, err := dec.Token()
				if err != nil {
					return err
				}
				if _, end := child.(xml.EndElement); end {
					break
				}
				switch child.(type) {
				case xml.CharData, xml.Comment:
				default:
					return invalid
				}
			}
		default:
			return invalid
		}
	}
}

func decodeWriteReceipt(data []byte) (writeReceipt, bool) {
	var r writeReceipt
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.CharsetReader = charset.NewReaderLabel
	// Accept an optional declaration and whitespace/comments, but not
	// arbitrary text or additional markup before the response root.
	for {
		t, err := dec.Token()
		if err != nil {
			return r, false
		}
		switch t := t.(type) {
		case xml.StartElement:
			if err := dec.DecodeElement(&r, &t); err != nil {
				return r, false
			}
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return r, false
			}
			continue
		case xml.Comment:
			continue
		case xml.ProcInst:
			if t.Target != "xml" {
				return r, false
			}
			continue
		default:
			return r, false
		}
		break
	}
	for {
		t, err := dec.Token()
		if err == io.EOF {
			return r, true
		}
		if err != nil {
			return r, false
		}
		switch t := t.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return r, false
			}
		case xml.Comment:
		default:
			return r, false
		}
	}
}

// Only fixed diagnostics and sanitized causes are exposed, including to
// errors.Is/As. Neither request URLs nor arbitrary device response text or
// transport error trees are retained.
type writeFailure struct {
	text  string
	cause error
}

func (e writeFailure) Error() string     { return e.text }
func (e writeFailure) SafeError() string { return e.text }
func (e writeFailure) Unwrap() error     { return e.cause }

// Only a positively established refusal of the upload carries this marker.
// A pre-dispatch failure or an unsuccessful readback does not establish
// that the write was refused, even if it bears an HTTP status or no
// ErrOutcomeUnknown marker.
type writeRefusal struct{ writeFailure }

func (writeRefusal) DeviceRefused() {}

type xmlStatus int

func (s xmlStatus) Error() string      { return fmt.Sprintf("XML status %d", int(s)) }
func (s xmlStatus) VendorCode() string { return strconv.Itoa(int(s)) }

func kempWriteFailure(ctx context.Context, cmd string, status, appStatus int, message string, cause error, unknown bool) writeFailure {
	text := cmd + ": "
	if status != 0 {
		text += fmt.Sprintf("HTTP %d: ", status)
	}
	text += message
	if appStatus != 0 {
		text += fmt.Sprintf(" (XML status %d)", appStatus)
	}
	cause = joinKempCaller(ctx, cause)
	if cause != nil {
		text += ": " + devmsg.Safe(cause)
	}
	if unknown {
		text += "; the change is unconfirmed; verify the certificate before retrying"
		cause = errors.Join(certpush.ErrOutcomeUnknown, cause)
	}
	if appStatus != 0 {
		cause = errors.Join(xmlStatus(appStatus), cause)
	}
	if status != 0 {
		cause = errors.Join(&httpx.StatusError{Code: status}, cause)
	}
	return writeFailure{text: text, cause: cause}
}

func joinKempCaller(ctx context.Context, err error) error {
	if marker := ctx.Err(); marker != nil && !errors.Is(err, marker) {
		return errors.Join(err, marker)
	}
	return err
}

// A concrete standard dial refusal or TLS verification failure precedes
// the write. An arbitrary transport failure does not establish that.
func kempDialFailure(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op != nil && op.Op == "dial" && errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var dns *net.DNSError
	return errors.As(err, &dns) && dns != nil && dns.IsNotFound
}

func safeKempTransport(err error) error {
	var safe []error
	if trust := safeKempTrust(err); trust != nil {
		safe = append(safe, trust)
	}
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE, syscall.ECONNABORTED} {
		if errors.Is(err, marker) {
			safe = append(safe, marker)
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns != nil {
		safe = append(safe, &net.DNSError{Err: "DNS lookup failed", IsTimeout: dns.IsTimeout, IsTemporary: dns.IsTemporary, IsNotFound: dns.IsNotFound})
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && !errors.Is(errors.Join(safe...), context.DeadlineExceeded) {
		safe = append(safe, context.DeadlineExceeded)
	}
	if len(safe) == 0 {
		return devmsg.Own("upload request or response interrupted")
	}
	return errors.Join(safe...)
}

func safeKempTrust(err error) error {
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) {
		return &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")}
	}
	if _, ok := kempTrustAs[x509.HostnameError, *x509.HostnameError](err); ok {
		return x509.HostnameError{Certificate: &x509.Certificate{}}
	}
	if _, ok := kempTrustAs[x509.UnknownAuthorityError, *x509.UnknownAuthorityError](err); ok {
		return x509.UnknownAuthorityError{}
	}
	if invalid, ok := kempTrustAs[x509.CertificateInvalidError, *x509.CertificateInvalidError](err); ok {
		return x509.CertificateInvalidError{Reason: invalid.Reason}
	}
	if _, ok := kempTrustAs[x509.SystemRootsError, *x509.SystemRootsError](err); ok {
		return x509.SystemRootsError{}
	}
	if _, ok := kempTrustAs[x509.UnhandledCriticalExtension, *x509.UnhandledCriticalExtension](err); ok {
		return x509.UnhandledCriticalExtension{}
	}
	if _, ok := kempTrustAs[x509.ConstraintViolationError, *x509.ConstraintViolationError](err); ok {
		return x509.ConstraintViolationError{}
	}
	if algo, ok := kempTrustAs[x509.InsecureAlgorithmError, *x509.InsecureAlgorithmError](err); ok {
		return algo
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return x509.ErrUnsupportedAlgorithm
	}
	return nil
}

func kempTrustAs[T error, P interface {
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
