package sonicwall

import (
	"context"
	"crypto/tls"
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

type notDispatched struct{ error }

func (e notDispatched) Unwrap() error { return e.error }

type safeTimeout struct{}

func (safeTimeout) Error() string   { return "timed out" }
func (safeTimeout) Timeout() bool   { return true }
func (safeTimeout) Temporary() bool { return false }

type safeNetwork struct{}

func (safeNetwork) Error() string   { return "network error" }
func (safeNetwork) Timeout() bool   { return false }
func (safeNetwork) Temporary() bool { return false }

type safeRedirect struct{}

func (safeRedirect) Error() string         { return "refusing redirect to another address" }
func (safeRedirect) SafeError() string     { return "refusing redirect to another address" }
func (safeRedirect) RedirectRefused() bool { return true }

// safeCause keeps typed, fixed diagnostic facts, not request URLs, SonicOS
// messages or arbitrary returned codes. In particular, neither an original
// url.Error nor the response body containing import material escapes here.
func safeCause(err error) error {
	if err == nil {
		return nil
	}
	var causes []error
	for _, marker := range []error{
		context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded,
		io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed,
		syscall.ECONNRESET, syscall.ECONNREFUSED, errResultUnconfirmed, errReported,
		errDifferentSetting, errDifferentLeaf,
	} {
		if errors.Is(err, marker) {
			causes = append(causes, marker)
		}
	}
	var status *httpx.StatusError
	if errors.As(err, &status) {
		causes = append(causes, &httpx.StatusError{Code: status.Code})
	}
	var redirect devmsg.RedirectRefuser
	if errors.As(err, &redirect) && redirect.RedirectRefused() {
		causes = append(causes, safeRedirect{})
	}
	var untrusted *tls.CertificateVerificationError
	if errors.As(err, &untrusted) {
		causes = append(causes, &tls.CertificateVerificationError{Err: errors.New("the firewall's certificate was not trusted")})
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		causes = append(causes, &net.OpError{Op: "dial", Err: errors.New("could not open the connection")})
	}
	var ne net.Error
	if errors.As(err, &ne) {
		if ne.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
			causes = append(causes, safeTimeout{})
		} else if !ne.Timeout() && !errors.Is(err, context.Canceled) && !httpx.ConnectionDropped(err) && !(op != nil && op.Op == "dial") {
			causes = append(causes, safeNetwork{})
		}
	}
	var before notDispatched
	if errors.As(err, &before) {
		causes = append(causes, notDispatched{devmsg.Own("request not dispatched")})
	}
	if len(causes) == 0 {
		return devmsg.Own("the SonicOS request did not complete")
	}
	return errors.Join(causes...)
}

func dialFailed(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func preDispatch(err error) bool {
	var before notDispatched
	var untrusted *tls.CertificateVerificationError
	var op *net.OpError
	return errors.As(err, &before) || errors.As(err, &untrusted) ||
		(errors.As(err, &op) && op.Op == "dial")
}

// answered is a complete SonicOS status object with success:false. Codes
// retained here are only fixed recognized tokens. A bare HTTP error is
// not positive evidence that a mutation was refused.
type answered struct {
	cause error
	codes []string
}

func (e *answered) Error() string {
	msg := "SonicOS reported failure"
	if len(e.codes) > 0 {
		msg += " (code " + strings.Join(e.codes, ", ") + ")"
	}
	if e.cause != nil {
		var h devmsg.HTTPStatuser
		if errors.As(e.cause, &h) {
			msg += ": " + http.StatusText(h.HTTPStatus()) + " (" + (&httpx.StatusError{Code: h.HTTPStatus()}).Error() + ")"
		}
	}
	return msg
}
func (e *answered) SafeError() string { return e.Error() }
func (e *answered) Unwrap() error     { return errors.Join(errReported, e.cause) }
func (e *answered) DeviceRefused()    {}

func positiveRefusal(err error) bool {
	var answer *answered
	return errors.As(err, &answer)
}

// formRefused limits the import-form hint and name-set retry to a reported
// device refusal, not authentication/rights or throttling responses.
func refused(err error) bool {
	var answer *answered
	if !errors.As(err, &answer) {
		return false
	}
	var se *httpx.StatusError
	if errors.As(err, &se) {
		switch se.Code {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
			return false
		}
	}
	for _, code := range answer.codes {
		if code == "E_UNAUTHORIZED" || code == "E_FORBIDDEN" {
			return false
		}
	}
	return true
}

// secondaryCleanup reports a cleanup failure without allowing it to
// override a known earlier disposition. CleanupIncomplete applies only
// when the primary publication is acknowledged.
func secondaryCleanup(primary, cleanup error, step string) error {
	if cleanup == nil {
		return primary
	}
	if primary == nil {
		return devmsg.CleanupIncomplete(step, safeCause(cleanup))
	}
	return errors.Join(primary, devmsg.Upload(step, safeCause(cleanup)))
}

var (
	errDifferentSetting = errors.New("web management still uses another certificate")
	errDifferentLeaf    = errors.New("web management serves another certificate")
)

func commitOutcomeUnknown(name string, err error) error {
	op := "sonicwall: imported " + name + " and set it for web management, but certpush can't tell whether the commit took effect"
	for _, reason := range []error{errDifferentSetting, errDifferentLeaf} {
		if errors.Is(err, reason) {
			op += "; " + reason.Error()
		}
	}
	return devmsg.OutcomeUnknown(op, safeCause(err))
}

// A stage or commit request with no affirmative rejection or pre-dispatch
// boundary is uncertain, even when the transport reported an HTTP error.
func mutationError(step string, err error) error {
	if positiveRefusal(err) || preDispatch(err) {
		return devmsg.Upload(step, err)
	}
	return devmsg.OutcomeUnknown(step, safeCause(err))
}

// sessionRetained is safe fixed recovery guidance. Ending the session can
// discard pending settings, so an unresolved mutation cannot be followed
// by a logout that might race its completion.
type sessionRetained struct{ cause error }

func (e sessionRetained) Error() string {
	return e.cause.Error() + "; API session retained; inspect pending configuration and session ownership before ending it or retrying"
}
func (e sessionRetained) SafeError() string { return e.Error() }
func (e sessionRetained) Unwrap() error     { return e.cause }
