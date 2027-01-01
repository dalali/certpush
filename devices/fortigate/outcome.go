package fortigate

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

type safeTimeout struct{}

func (safeTimeout) Error() string   { return "timed out" }
func (safeTimeout) Timeout() bool   { return true }
func (safeTimeout) Temporary() bool { return false }

type safeNetwork struct{}

func (safeNetwork) Error() string   { return "network error" }
func (safeNetwork) Timeout() bool   { return false }
func (safeNetwork) Temporary() bool { return false }

// A positive, documented FortiOS error envelope. The numeric code and
// transport status are safe facts; neither message nor body is retained.
type fortiRefusal struct {
	code     int
	hasCode  bool
	embedded int
	cause    error
}

func (e fortiRefusal) Error() string {
	msg := "FortiOS refused the request"
	if e.hasCode {
		msg += fmt.Sprintf(" (error %d)", e.code)
	}
	var h devmsg.HTTPStatuser
	if errors.As(e.cause, &h) && h.HTTPStatus() != http.StatusOK {
		msg += fmt.Sprintf(": HTTP %d", h.HTTPStatus())
	}
	return msg
}
func (e fortiRefusal) SafeError() string { return e.Error() }
func (e fortiRefusal) Unwrap() error     { return e.cause }
func (e fortiRefusal) DeviceRefused()    {}
func (e fortiRefusal) VendorCode() string {
	if e.hasCode {
		return strconv.Itoa(e.code)
	}
	return ""
}

// Project typed causes without retaining a device's URL, body, names,
// certificate contents, or arbitrary messages. A secondary error never
// gains a primary DeviceRefused marker through this projection.
type safeVendorCode int

func (v safeVendorCode) Error() string      { return fmt.Sprintf("FortiOS error %d", v) }
func (v safeVendorCode) VendorCode() string { return strconv.Itoa(int(v)) }

func safeCause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	var refusal fortiRefusal
	if errors.As(err, &refusal) && refusal.hasCode {
		facts = append(facts, safeVendorCode(refusal.code))
	}
	var cli cliRefusal
	if errors.As(err, &cli) {
		facts = append(facts, safeVendorCode(cli.code))
	}
	var projected safeVendorCode
	if errors.As(err, &projected) {
		facts = append(facts, projected)
	}
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var status *httpx.StatusError
	if errors.As(err, &status) {
		facts = append(facts, &httpx.StatusError{Code: status.Code})
	}
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) {
		facts = append(facts, &tls.CertificateVerificationError{Err: errors.New("TLS certificate verification failed")})
	}
	var dial *net.OpError
	if errors.As(err, &dial) {
		switch dial.Op {
		case "dial", "read", "write":
			facts = append(facts, &net.OpError{Op: dial.Op, Err: errors.New("network operation did not complete")})
		}
	}
	var ne net.Error
	if errors.As(err, &ne) {
		if ne.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
			facts = append(facts, safeTimeout{})
		} else if !ne.Timeout() && len(facts) == 0 {
			facts = append(facts, safeNetwork{})
		}
	}
	if len(facts) == 0 {
		return devmsg.Own("FortiOS operation did not complete")
	}
	return errors.Join(facts...)
}
func preDispatch(err error) bool {
	var trust *tls.CertificateVerificationError
	var op *net.OpError
	return errors.As(err, &trust) || (errors.As(err, &op) && op.Op == "dial")
}
func unknownMutation(step string, err error) error {
	return devmsg.OutcomeUnknown(step, safeCause(err))
}
func partialBinding(step string, err error) error {
	return devmsg.OutcomeUnknown(step+"; another requested binding was already acknowledged", safeCause(err))
}

// An affirmative mutation receipt must have the documented status field.
// Avoid Go's permissive case-insensitive duplicate struct field behavior.
func uniqueFortiObject(data []byte) bool {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !json.Valid(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 64 {
			return false
		}
		tok, err := d.Token()
		if err != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return false
				}
				name, ok := k.(string)
				if !ok {
					return false
				}
				fold := strings.Map(func(r rune) rune {
					least := r
					for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
						if next < least {
							least = next
						}
					}
					return least
				}, name)
				if seen[fold] {
					return false
				}
				seen[fold] = true
				if !walk(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim('}')
		case json.Delim('['):
			for d.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim(']')
		default:
			return true
		}
	}
	return walk(0)
}

func decodeFortiStatus(raw map[string]json.RawMessage) (status string, code int, hasCode bool, embedded int, valid bool) {
	for key := range raw {
		for _, canonical := range []string{"status", "error", "http_status"} {
			if strings.EqualFold(key, canonical) && key != canonical {
				return "", 0, false, 0, false
			}
		}
	}
	if v, exists := raw["status"]; exists {
		if json.Unmarshal(v, &status) != nil || status == "" {
			return "", 0, false, 0, false
		}
	}
	if v, exists := raw["http_status"]; exists {
		var value *int
		if json.Unmarshal(v, &value) != nil || value == nil {
			return "", 0, false, 0, false
		}
		embedded = *value
		if (status == "success" || status == "") && (embedded < 200 || embedded >= 300) || status == "error" && (embedded < 400 || embedded >= 600) {
			return "", 0, false, 0, false
		}
	}
	if v, exists := raw["error"]; exists {
		var number *int
		if json.Unmarshal(v, &number) != nil || number == nil {
			return "", 0, false, 0, false
		}
		code, hasCode = *number, true
		// A success with a nonzero device error, or failure with an
		// explicit zero error, is contradictory, not affirmative.
		if (status == "success" || status == "") && code != 0 || status == "error" && code == 0 {
			return "", 0, false, 0, false
		}
	}
	return status, code, hasCode, embedded, true
}
