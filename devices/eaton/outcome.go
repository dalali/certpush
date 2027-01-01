package eaton

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

const replyLimit = 2 << 20

type safeTimeout struct{}

func (safeTimeout) Error() string   { return "timed out" }
func (safeTimeout) Timeout() bool   { return true }
func (safeTimeout) Temporary() bool { return false }

type safeRedirectRefusal struct{}

func (safeRedirectRefusal) Error() string         { return "refusing redirect to another address" }
func (safeRedirectRefusal) SafeError() string     { return "refusing redirect to another address" }
func (safeRedirectRefusal) RedirectRefused() bool { return true }

// Project only safe facts, not an arbitrary URL/transport/device error tree.
func safeCause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var redirected devmsg.RedirectRefuser
	if errors.As(err, &redirected) && redirected.RedirectRefused() {
		facts = append(facts, safeRedirectRefusal{})
	}
	var status *httpx.StatusError
	if errors.As(err, &status) && status != nil {
		facts = append(facts, &httpx.StatusError{Code: status.Code})
	}
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) && trust != nil {
		facts = append(facts, &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")})
	}
	var op *net.OpError
	if errors.As(err, &op) && op != nil && op.Op == "dial" {
		facts = append(facts, &net.OpError{Op: "dial", Err: devmsg.Own("could not open the HTTPS connection")})
	}
	var n net.Error
	if errors.As(err, &n) && n.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, safeTimeout{})
	}
	if len(facts) == 0 {
		return devmsg.Own("HTTPS request or response did not complete")
	}
	return errors.Join(facts...)
}

type operation int

const (
	readOnly operation = iota
	generateCSR
	importSigned
)

// The login's existing same-origin redirect behavior is retained. The
// certificate writes cannot be redirected or replayed, even with a supplied
// HTTP client. Only positive standard-transport pre-dispatch evidence can
// establish that a failed mutation never reached the HTTP connection.
func (d *Device) do(ctx context.Context, req *http.Request, op string, kind operation) ([]byte, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	mutating := kind != readOnly
	client := *d.client
	var connected, sent atomic.Bool
	if mutating {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		req.GetBody = nil
		req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil {
					sent.Store(true)
				}
			},
		}))
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	unknown := func(cause error) error {
		return devmsg.OutcomeUnknown("eaton: "+op, errors.Join(safeCause(cause), ctx.Err()))
	}
	failed := func(cause error) error { return devmsg.Upload("eaton: "+op, errors.Join(safeCause(cause), ctx.Err())) }
	resp, e := client.Do(req)
	if e != nil {
		tr := client.Transport
		if tr == nil {
			tr = http.DefaultTransport
		}
		_, standard := tr.(*http.Transport)
		if mutating && (!standard || connected.Load() || sent.Load()) {
			return nil, unknown(e)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, failed(e)
	}
	defer resp.Body.Close()
	status := &httpx.StatusError{Code: resp.StatusCode}
	wanted := resp.StatusCode >= 200 && resp.StatusCode < 300
	if mutating {
		wanted = resp.StatusCode == http.StatusOK || (kind == importSigned && resp.StatusCode == http.StatusNoContent)
		if !wanted && (resp.StatusCode < 400 || resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429) {
			return nil, unknown(status)
		}
	}
	if !wanted && !mutating {
		return nil, devmsg.Wrap("eaton: "+op, status)
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, replyLimit+1))
	incomplete := readErr != nil || len(raw) > replyLimit || (resp.ContentLength > 0 && int64(len(raw)) != resp.ContentLength)
	if !wanted {
		trim := bytes.TrimSpace(raw)
		media := strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]))
		declared := media == "application/json" || strings.HasSuffix(media, "+json")
		malformed := (declared || (len(trim) > 0 && (trim[0] == '{' || trim[0] == '['))) && !refusalReceipt(trim)
		positive := false
		if kind == generateCSR {
			positive = containsCSRReceipt(raw)
		} else {
			_, positive = importReceipt(raw)
		}
		if incomplete || malformed || positive {
			return nil, unknown(errors.Join(status, readErr))
		}
		return nil, devmsg.Wrap("eaton: "+op, status)
	}
	if incomplete || (mutating && resp.StatusCode == 204 && (len(raw) != 0 || resp.ContentLength > 0)) {
		if mutating {
			return nil, unknown(errors.Join(status, readErr))
		}
		return nil, failed(errors.Join(status, readErr))
	}
	return raw, nil
}

// Decode a single complete JSON object and reject duplicate keys using the
// same Unicode case-fold boundary as encoding/json. The visitor can still
// observe a positive field before a later contradictory/malformed field.
func scanObject(raw []byte, visit func(string, json.RawMessage)) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	first, e := dec.Token()
	if e != nil || first != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	valid := utf8.Valid(raw)
	fold := func(r rune) rune {
		smallest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < smallest {
				smallest = next
			}
		}
		return smallest
	}
	for dec.More() {
		tok, e := dec.Token()
		key, ok := tok.(string)
		if e != nil || !ok {
			return false
		}
		key = strings.Map(fold, key)
		if seen[key] {
			valid = false
		}
		seen[key] = true
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return false
		}
		visit(key, value)
	}
	end, e := dec.Token()
	if e != nil || end != json.Delim('}') {
		return false
	}
	_, e = dec.Token()
	return valid && e == io.EOF
}

// Discovery contains nested decision fields. Reject duplicate/case-folded
// keys at every level before a link is interpreted, with bounded depth.
func uniqueObject(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 64 {
			return false
		}
		tok, e := dec.Token()
		if e != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, e := dec.Token()
				s, ok := k.(string)
				if e != nil || !ok {
					return false
				}
				folded := strings.Map(func(r rune) rune {
					smallest := r
					for n := unicode.SimpleFold(r); n != r; n = unicode.SimpleFold(n) {
						if n < smallest {
							smallest = n
						}
					}
					return smallest
				}, s)
				if seen[folded] || !value(depth+1) {
					return false
				}
				seen[folded] = true
			}
			end, e := dec.Token()
			return e == nil && end == json.Delim('}')
		case json.Delim('['):
			for dec.More() {
				if !value(depth + 1) {
					return false
				}
			}
			end, e := dec.Token()
			return e == nil && end == json.Delim(']')
		default:
			_, delim := tok.(json.Delim)
			return !delim
		}
	}
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 || trim[0] != '{' || !value(0) {
		return false
	}
	_, e := dec.Token()
	return e == io.EOF
}

func nullField(b []byte) bool { return bytes.Equal(bytes.TrimSpace(b), []byte("null")) }
func intField(b []byte) (int, bool) {
	if nullField(b) {
		return 0, false
	}
	var n int
	e := json.Unmarshal(b, &n)
	return n, e == nil
}

func explicitError(b []byte) bool {
	trim := bytes.TrimSpace(b)
	if nullField(trim) || bytes.Equal(trim, []byte(`""`)) {
		return false
	}
	var obj map[string]json.RawMessage
	var list []json.RawMessage
	if len(trim) > 0 && trim[0] == '{' && json.Unmarshal(trim, &obj) == nil && len(obj) == 0 {
		return false
	}
	if len(trim) > 0 && trim[0] == '[' && json.Unmarshal(trim, &list) == nil && len(list) == 0 {
		return false
	}
	return true
}

// These are explicit response fields, not text that happens to mention a
// status. No response body or unknown vendor error code is displayed.
type receiptFlags struct {
	invalid, positive, malformed bool
	classSeen, codeSeen          bool
	classCode, errorCode         int
}

func (f *receiptFlags) field(key string, value json.RawMessage) {
	switch key {
	case "CLASSCODE", "CLASS_CODE":
		n, ok := intField(value)
		if !ok {
			f.invalid, f.malformed = true, true
			return
		}
		if f.classSeen {
			f.invalid, f.malformed = true, true
		}
		f.classSeen = true
		f.classCode = n
	case "ERRORCODE", "ERROR_CODE":
		n, ok := intField(value)
		if !ok {
			f.invalid, f.malformed = true, true
			return
		}
		if f.codeSeen {
			f.invalid, f.malformed = true, true
		}
		f.codeSeen = true
		f.errorCode = n
		if n == 0 {
			f.positive = true
		}
	case "ERROR", "ERRORS":
		if explicitError(value) {
			f.invalid = true
		}
	case "SUCCESS":
		switch string(bytes.TrimSpace(value)) {
		case "true":
			f.positive = true
		case "false":
			f.invalid = true
		default:
			f.invalid, f.malformed = true, true
		}
	case "STATUS", "HTTP_STATUS", "HTTPSTATUS", "STATUS_CODE", "STATUSCODE":
		n, numeric := intField(value)
		if !numeric {
			var status string
			if nullField(value) || json.Unmarshal(value, &status) != nil {
				f.invalid, f.malformed = true, true
				return
			}
			status = strings.ToLower(strings.TrimSpace(status))
			if v, e := strconv.Atoi(status); e == nil {
				n, numeric = v, true
			} else if key == "STATUS" {
				switch status {
				case "ok", "success", "successful", "completed":
					f.positive = true
				case "failed", "failure", "error", "refused":
					f.invalid = true
				default:
					f.invalid, f.malformed = true, true
				}
				return
			} else {
				f.invalid, f.malformed = true, true
				return
			}
		}
		if numeric {
			switch {
			case n == 200 || n == 204:
				f.positive = true
			case n >= 400 && n < 500 && n != 408 && n != 429:
				f.invalid = true
			default:
				f.invalid, f.malformed = true, true
			}
		}
	}
}
func (f receiptFlags) valid() bool {
	return !f.invalid && (!f.codeSeen || f.errorCode == 0) && (!f.classSeen || f.classCode == 0)
}

// The HTTP refusal must not contradict a positive receipt or contain
// malformed decision fields. Do not infer a negative result from an arbitrary
// JSON envelope, even when the HTTP status is a clear client error.
func refusalReceipt(raw []byte) bool {
	var flags receiptFlags
	known := true
	ok := scanObject(raw, func(key string, v json.RawMessage) {
		flags.field(key, v)
		switch key {
		case "CLASSCODE", "CLASS_CODE", "ERRORCODE", "ERROR_CODE", "SUCCESS", "STATUS", "HTTP_STATUS", "HTTPSTATUS", "STATUS_CODE", "STATUSCODE":
		case "ERROR", "ERRORS":
			trim := bytes.TrimSpace(v)
			// An error envelope may itself contradict the HTTP refusal.
			// A scalar message or empty object/list is unambiguous.
			if len(trim) > 0 && (trim[0] == '{' || trim[0] == '[') && explicitError(trim) {
				known = false
			}
		default:
			known = false
		}
	})
	return ok && uniqueObject(raw) && known && !flags.malformed && !flags.positive
}

// A complete empty response or JSON acknowledgement with no contradictory
// failure evidence is the established HTTP-success contract for the M2
// import endpoint. It acknowledges the call, not the exact served leaf.
func importReceipt(raw []byte) (valid, positive bool) {
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 {
		return true, false
	}
	var flags receiptFlags
	unrecognized := false
	ok := scanObject(trim, func(key string, v json.RawMessage) {
		flags.field(key, v)
		switch key {
		case "CLASSCODE", "CLASS_CODE", "ERRORCODE", "ERROR_CODE", "ERROR", "ERRORS", "SUCCESS", "STATUS", "HTTP_STATUS", "HTTPSTATUS", "STATUS_CODE", "STATUSCODE":
		default:
			unrecognized = true
		}
	})
	// No arbitrary response envelope establishes confirmation. Accept
	// the established empty object or known status/error fields with no
	// contradictory evidence. In particular, do not ignore nested errors.
	return ok && uniqueObject(trim) && flags.valid() && !unrecognized, flags.positive
}

func containsCSRReceipt(raw []byte) bool {
	if bytes.Contains(raw, []byte("-----BEGIN CERTIFICATE REQUEST-----")) || bytes.Contains(raw, []byte("-----BEGIN NEW CERTIFICATE REQUEST-----")) {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		tok, e := dec.Token()
		if e != nil {
			return false
		}
		if s, ok := tok.(string); ok && (strings.Contains(s, "-----BEGIN CERTIFICATE REQUEST-----") || strings.Contains(s, "-----BEGIN NEW CERTIFICATE REQUEST-----")) {
			return true
		}
	}
}
