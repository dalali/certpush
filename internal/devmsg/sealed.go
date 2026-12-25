package devmsg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
)

// Upload wraps the error of a step that sent a private key or a
// certificate. Its text keeps certpush's own words (the operation and what
// each layer of certpush added) and drops what the device wrote: an error
// that carries device text says so by implementing DeviceText, and is
// replaced by its SafeError. Where a wrapper's text can't be split from
// what it wraps, only the HTTP status, exit status, vendor error code, or
// a cancelled or dropped connection is kept. errors.Is and errors.As still see the
// original error, so callers that look for a status or a sentinel keep
// working.
func Upload(op string, err error) error {
	if err == nil {
		return nil
	}
	var s *sealed
	if errors.As(err, &s) {
		return err
	}
	return &sealed{op: op, what: safeText(err), err: err}
}

// DeviceText is an error whose text includes what a device wrote.
// SafeError is the same error in certpush's own words only.
type DeviceText interface{ SafeError() string }

func safeText(err error) string {
	if d, ok := err.(DeviceText); ok {
		return d.SafeError()
	}
	if !carriesDeviceText(err) {
		return err.Error()
	}
	inner := errors.Unwrap(err)
	if inner == nil {
		// A leaf that doesn't say it carries device text is certpush's own
		// (errors.New, a sentinel, a cancelled context).
		return err.Error()
	}
	full, in := err.Error(), inner.Error()
	if strings.HasSuffix(full, in) {
		return full[:len(full)-len(in)] + safeText(inner)
	}
	return describe(err)
}

// carriesDeviceText reports whether any error in err's tree says it holds
// device text.
func carriesDeviceText(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := err.(DeviceText); ok {
		return true
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return carriesDeviceText(u.Unwrap())
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			if carriesDeviceText(e) {
				return true
			}
		}
	}
	return false
}

type sealed struct {
	op, what string
	err      error
}

func (e *sealed) Error() string { return e.op + ": " + e.what }
func (e *sealed) Unwrap() error { return e.err }

// HTTPStatuser is an error that knows the HTTP status of the answer.
type HTTPStatuser interface{ HTTPStatus() int }

// ExitStatuser is an error that knows a command's exit status, as
// golang.org/x/crypto/ssh's ExitError does.
type ExitStatuser interface{ ExitStatus() int }

// VendorCoder is an error that carries an error code the vendor's API
// documents, never a message.
type VendorCoder interface{ VendorCode() string }

func describe(err error) string {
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
	var ne net.Error
	if len(parts) == 0 && errors.As(err, &ne) {
		if ne.Timeout() {
			return "timed out"
		}
		return "network error"
	}
	if len(parts) == 0 {
		return "refused (the device's answer is kept out of this message)"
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
		return safeText(e.err) + e.own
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
func (e *rewritten) SafeError() string { return e.hide(safeText(e.err)) }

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
	return safeText(e.err) + " (" + e.label + ": " + safeText(e.other) + ")"
}
