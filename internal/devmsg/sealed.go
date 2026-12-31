package devmsg

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"

	"github.com/dalali/certpush"
)

// Upload wraps the error of a step that sent a private key or a
// certificate. Its text is op followed by a summary built only from what
// certpush can vouch for: the SafeError of each error that implements
// DeviceText, and otherwise the HTTP status, exit status, a cancelled or
// timed-out step, or a dropped connection. Text of any other error in the
// tree is left out, wrappers included, because certpush can't tell what in
// it came from the device. Nested and combined errors (errors.Join, Also)
// are summarised part by part. errors.Is and errors.As still see the
// original error, so callers that look for a status or a sentinel keep
// working.
func Upload(op string, err error) error {
	if err == nil {
		return nil
	}
	// Only an error that is itself an upload error is passed through. One
	// inside wrappers or joined errors is summarised with them by Safe.
	if s, ok := err.(*sealed); ok {
		return s
	}
	what := Safe(err)
	if strings.HasPrefix(what, op+":") || strings.HasPrefix(what, op+" ") {
		// The summary already names the step (a message of certpush's own
		// that starts with it): say it once.
		return &sealed{what: what, err: err}
	}
	return &sealed{op: op, what: what, err: err}
}

// OutcomeUnknown reports an unconfirmed publication with safe diagnostics.
// The operation must be certpush's own fixed words. The cause remains available
// to errors.Is and errors.As, but device text is not printed.
func OutcomeUnknown(op string, cause error) error {
	return outcome(op, certpush.ErrOutcomeUnknown, cause)
}

// CleanupIncomplete reports a cleanup error after acknowledged publication.
// The operation must be certpush's own fixed words; this does not imply the
// endpoint serves the certificate or that cleanup has succeeded.
func CleanupIncomplete(op string, cause error) error {
	return outcome(op, certpush.ErrInstallCleanupIncomplete, cause)
}

func outcome(op string, marker, cause error) error {
	err := errors.Join(marker, cause)
	return &sealed{op: op, what: outcomeSummary(err), err: err}
}

// outcomeSummary uses only the winning disposition and typed diagnostic
// facts, not nested error text (even a sealed or DeviceText error can
// describe a secondary operation with a conflicting disposition).
func outcomeSummary(err error) string {
	what := "publication outcome unknown"
	if !errors.Is(err, certpush.ErrOutcomeUnknown) {
		what = "publication acknowledged, cleanup incomplete; check cleanup manually"
	}
	var parts []string
	seen := map[string]bool{}
	var visit func(error)
	visit = func(e error) {
		if e == nil {
			return
		}
		// The same fact may be visible from both a wrapper and the
		// cause; only print it once.
		if part := describeFacts(e); part != refused && !seen[part] {
			parts = append(parts, part)
			seen[part] = true
		}
		switch u := e.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range u.Unwrap() {
				visit(child)
			}
		case interface{ Unwrap() error }:
			visit(u.Unwrap())
		}
	}
	visit(err)
	if len(parts) != 0 {
		what += ": " + strings.Join(parts, "; ")
	}
	return what
}

// DeviceText is an error whose Error text may include what a device wrote.
// SafeError is the same error built only from certpush's own words and
// from other errors' Safe text, never from what the device sent.
type DeviceText interface{ SafeError() string }

// Safe is err's text for an upload error: see Upload.
func Safe(err error) string {
	if err == nil {
		return ""
	}
	if s, ok := err.(*sealed); ok {
		return s.Error()
	}
	unknown := errors.Is(err, certpush.ErrOutcomeUnknown)
	var refusal interface{ DeviceRefused() }
	// For competing dispositions, use only the authoritative marker and
	// typed facts. Also is a generic composition of separate failures and
	// can otherwise describe a secondary error as a primary refusal.
	if errors.Is(err, certpush.ErrInstallCleanupIncomplete) || (unknown && errors.As(err, &refusal)) {
		return outcomeSummary(err)
	}
	if d, ok := err.(DeviceText); ok {
		if _, combined := err.(*also); unknown && combined {
			return outcomeSummary(err)
		}
		// Provider-owned DeviceText already promises a safe diagnostic.
		// Preserve its operation-specific uncertainty (and our fixed-word
		// wrappers), rather than losing the actual reason or earlier
		// attempt's safe status. Generic joins are handled below.
		what := d.SafeError()
		if unknown && strings.Contains(what, refused) {
			// A provider may delegate a secondary opaque cause to Safe;
			// its generic fallback must not contradict the unknown result.
			return outcomeSummary(err)
		}
		return what
	}
	if unknown {
		return outcomeSummary(err)
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		if in := u.Unwrap(); in != nil {
			if t := Safe(in); t != refused {
				return t
			}
		}
	case interface{ Unwrap() []error }:
		var parts []string
		for _, e := range u.Unwrap() {
			if t := Safe(e); t != "" {
				parts = append(parts, t)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "; ")
		}
	}
	return describe(err)
}

// Own is a message in certpush's own words, which Upload keeps whole. Use
// it only for text certpush wrote, never for anything a device sent.
func Own(msg string) error { return ownErr(msg) }

type ownErr string

func (e ownErr) Error() string     { return string(e) }
func (e ownErr) SafeError() string { return string(e) }

const refused = "refused (the device's answer is kept out of this message)"

type sealed struct {
	op, what string
	err      error
}

func (e *sealed) Error() string {
	if e.op == "" {
		return e.what
	}
	return e.op + ": " + e.what
}
func (e *sealed) Unwrap() error { return e.err }

// HTTPStatuser is an error that knows the HTTP status of the answer.
type HTTPStatuser interface{ HTTPStatus() int }

// ExitStatuser is an error that knows a command's exit status, as
// golang.org/x/crypto/ssh's ExitError does.
type ExitStatuser interface{ ExitStatus() int }

// VendorCoder is an error that carries an error code the vendor's API
// documents, never a message.
type VendorCoder interface{ VendorCode() string }

// RedirectRefuser is implemented by an error for a redirect certpush
// refused to follow (internal/httpx).
type RedirectRefuser interface{ RedirectRefused() bool }

func describe(err error) string {
	switch {
	case errors.Is(err, certpush.ErrOutcomeUnknown):
		return "publication outcome unknown"
	case errors.Is(err, certpush.ErrInstallCleanupIncomplete):
		return "publication acknowledged, cleanup incomplete; check cleanup manually"
	}
	return describeFacts(err)
}

// describeFacts reports only existing typed diagnostic facts, never an
// install disposition or arbitrary device text.
func describeFacts(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed), errors.Is(err, syscall.ECONNRESET):
		return "the connection dropped"
	}
	var parts []string
	var h HTTPStatuser
	if errors.As(err, &h) {
		parts = append(parts, fmt.Sprintf("HTTP %d", h.HTTPStatus()))
	}
	var x ExitStatuser
	if errors.As(err, &x) {
		parts = append(parts, fmt.Sprintf("exit status %d", x.ExitStatus()))
	}
	var v VendorCoder
	if errors.As(err, &v) && v.VendorCode() != "" {
		parts = append(parts, "error code "+Short(v.VendorCode()))
	}
	if len(parts) == 0 {
		// Failures on certpush's own side of the connection: fixed words
		// that say what to look at.
		var unknown x509.UnknownAuthorityError
		var invalid x509.CertificateInvalidError
		var host x509.HostnameError
		var verr *tls.CertificateVerificationError
		var record tls.RecordHeaderError
		var recordPtr *tls.RecordHeaderError
		var rr RedirectRefuser
		var dns *net.DNSError
		switch {
		case errors.As(err, &host):
			return "the device's certificate doesn't name the address used"
		case errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &verr):
			return "the device's certificate isn't trusted (set the provider's CA file, or its insecure setting for a factory certificate)"
		case errors.Is(err, http.ErrSchemeMismatch):
			return "the endpoint answered with HTTP instead of HTTPS"
		case errors.As(err, &record), errors.As(err, &recordPtr):
			return "the endpoint sent an invalid TLS record or a non-TLS response"
		case errors.As(err, &rr) && rr.RedirectRefused():
			return "redirected to another address, refused"
		case errors.Is(err, syscall.ECONNREFUSED):
			return "connection refused"
		case errors.As(err, &dns) && dns.IsNotFound:
			return "host name not found"
		}
	}
	var ne net.Error
	if len(parts) == 0 && errors.As(err, &ne) {
		if ne.Timeout() {
			return "timed out"
		}
		return "network error"
	}
	if len(parts) == 0 {
		return refused
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += ", " + p
	}
	return out
}

// Said is an error in certpush's words followed by what the device said.
// Its SafeError leaves the device's words out.
func Said(own, said string) error { return &saidErr{own: own, said: Short(said)} }

// WithSaid adds certpush's own words (own, such as a documented error
// code) and what the device said, in brackets, to err. errors.Is and
// errors.As still see err; SafeError leaves the device's words out.
func WithSaid(err error, own, said string) error {
	return &saidErr{err: err, own: own, said: Short(said)}
}

type saidErr struct {
	own, said string
	err       error
}

func (e *saidErr) Error() string {
	if e.err != nil {
		if e.said == "" {
			return e.err.Error() + e.own
		}
		return e.err.Error() + e.own + " (" + e.said + ")"
	}
	if e.said == "" {
		return e.own
	}
	return e.own + ": " + e.said
}

func (e *saidErr) Unwrap() error { return e.err }

func (e *saidErr) SafeError() string {
	if e.err != nil {
		return Safe(e.err) + e.own
	}
	return e.own
}

// Rewritten is err with its text passed through hide, for example to take
// a password out of a URL. It keeps err's tree for errors.Is and errors.As,
// and hides the safe text the same way.
func Rewritten(err error, hide func(string) string) error {
	if err == nil {
		return nil
	}
	return &rewritten{err: err, hide: hide}
}

type rewritten struct {
	err  error
	hide func(string) string
}

func (e *rewritten) Error() string     { return e.hide(e.err.Error()) }
func (e *rewritten) Unwrap() error     { return e.err }
func (e *rewritten) SafeError() string { return e.hide(Safe(e.err)) }

// Also is err with a second, related failure in brackets, such as a retry
// in another form. Both stay visible to errors.Is and errors.As.
func Also(err error, label string, other error) error {
	return &also{err: err, label: label, other: other}
}

type also struct {
	err   error
	label string
	other error
}

func (e *also) Error() string {
	return e.err.Error() + " (" + e.label + ": " + e.other.Error() + ")"
}
func (e *also) Unwrap() []error { return []error{e.err, e.other} }
func (e *also) SafeError() string {
	return Safe(e.err) + " (" + e.label + ": " + Safe(e.other) + ")"
}

// Wrap is err with certpush's own words in front, as fmt.Errorf("%s: %w")
// would give, except that Upload keeps those words. Use it only for text
// certpush wrote.
func Wrap(own string, err error) error {
	if err == nil {
		return Own(own)
	}
	return &wrapped{own: own, err: err}
}

type wrapped struct {
	own string
	err error
}

func (e *wrapped) Error() string     { return e.own + ": " + e.err.Error() }
func (e *wrapped) Unwrap() error     { return e.err }
func (e *wrapped) SafeError() string { return e.own + ": " + Safe(e.err) }
