package avi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
	"unicode"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

type aviNetwork struct{}

func (aviNetwork) Error() string   { return "controller network error" }
func (aviNetwork) Timeout() bool   { return false }
func (aviNetwork) Temporary() bool { return false }

type aviTimeout struct{}

func (aviTimeout) Error() string   { return "timed out" }
func (aviTimeout) Timeout() bool   { return true }
func (aviTimeout) Temporary() bool { return false }

// safeCallCause retains only the fixed typed diagnostic evidence. In
// particular a URL error, remote certificate or response body must not
// become part of the public error tree.
func safeCallCause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{
		context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded,
		io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed,
		syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE,
	} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	if trust := safePortalTrustFailure(err); trust != nil {
		facts = append(facts, trust)
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		facts = append(facts, &net.DNSError{Err: "controller name lookup failed", IsNotFound: dns.IsNotFound, IsTimeout: dns.IsTimeout})
	}
	var dial *net.OpError
	if errors.As(err, &dial) && dial.Op == "dial" {
		facts = append(facts, &net.OpError{Op: "dial", Err: errors.New("could not open the controller connection")})
	}
	var ne net.Error
	if errors.As(err, &ne) {
		if ne.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
			facts = append(facts, aviTimeout{})
		} else if !ne.Timeout() && len(facts) == 0 {
			facts = append(facts, aviNetwork{})
		}
	}
	if len(facts) == 0 {
		return devmsg.Own("controller request or response was interrupted")
	}
	return errors.Join(facts...)
}

// These errors establish that the application-level request could not be
// dispatched. A generic transport failure after Do is not such proof.
func stagePreDispatch(err error) bool {
	var dns *net.DNSError
	var dial *net.OpError
	return safePortalTrustFailure(err) != nil || errors.As(err, &dns) ||
		(errors.As(err, &dial) && dial.Op == "dial")
}

func stageUnknown(ctx context.Context, step string, cause error) error {
	return devmsg.OutcomeUnknown(step+"; a staged certificate object may exist; no portal update was sent; inspect references before retrying", errors.Join(cause, ctx.Err()))
}

func stageResponseUnknown(ctx context.Context, step string, status int, cause error) error {
	return stageUnknown(ctx, step, errors.Join(&httpx.StatusError{Code: status}, cause))
}

func stageRefusedStatus(code int) bool {
	return code >= 400 && code < 500 && code != http.StatusRequestTimeout && code != http.StatusTooManyRequests
}

// completeCallObject checks the whole bounded JSON document. The response
// deciding fields must not have duplicate or case-conflicting spellings
// that a struct decoder could merge. This is used for non-PATCH receipts;
// the independently reviewed portal PATCH retains its own contract.
func completeCallObject(data []byte) bool {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !json.Valid(data) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 64 {
			return false
		}
		token, err := dec.Token()
		if err != nil {
			return false
		}
		switch token {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				key, err := dec.Token()
				if err != nil {
					return false
				}
				k, ok := key.(string)
				if !ok {
					return false
				}
				folded := foldCallKey(k)
				if seen[folded] {
					return false
				}
				seen[folded] = true
				if !walk(depth + 1) {
					return false
				}
			}
			end, err := dec.Token()
			return err == nil && end == json.Delim('}')
		case json.Delim('['):
			for dec.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			end, err := dec.Token()
			return err == nil && end == json.Delim(']')
		default:
			return true
		}
	}
	return walk(0)
}

// Match Unicode simple-fold equivalence used by Go field matching without
// accepting the aliases as actual deciding receipt keys.
func foldCallKey(key string) string {
	var result []rune
	for _, r := range key {
		least := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < least {
				least = next
			}
		}
		result = append(result, least)
	}
	return string(result)
}

// stageReceipt retains the actual HTTP receipt status for an otherwise
// syntactically complete but unconfirmed stage object.
type stageReceipt struct {
	result obj
	code   int
}

func (s *stageReceipt) UnmarshalJSON(data []byte) error { return json.Unmarshal(data, &s.result) }

// confirmedStage accepts the exact generated name and returned UUID, plus
// the documented optional status default or explicit FINISHED. A pending
// or ambiguous object must not be selected or deleted by guessed identity.
func confirmedStage(added obj, want string) (string, error) {
	var name, uuid string
	if json.Unmarshal(added["name"], &name) != nil || name != want ||
		json.Unmarshal(added["uuid"], &uuid) != nil || !uuidPattern.MatchString(uuid) {
		return "", errors.New("avi: controller did not confirm the staged certificate object")
	}
	// Do not treat an alias of the optional status as an omitted field.
	for key := range added {
		if foldCallKey(key) == foldCallKey("status") && key != "status" {
			return "", errors.New("avi: controller did not confirm the staged certificate status")
		}
	}
	if value, exists := added["status"]; exists {
		var s string
		if json.Unmarshal(value, &s) != nil || s != "SSL_CERTIFICATE_FINISHED" {
			return "", errors.New("avi: controller did not confirm the staged certificate status")
		}
	}
	return uuid, nil
}

func callInvalidError(operation string, code int, cause error) error {
	return fmt.Errorf("avi: invalid response for %s: %w", operation, errors.Join(&httpx.StatusError{Code: code}, cause))
}
