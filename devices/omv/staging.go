package omv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

const stagingReplyLimit = 8 << 20

// stage is only for CertificateMgmt.set and WebGui.setSettings. A lost
// acknowledgment does not establish that OMV left the configuration untouched.
// Do not repeat a stage or carry its secret-bearing request across a redirect.
func (s *session) stage(ctx context.Context, service, method string, params any) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	op := service + "." + method
	payload, err := json.Marshal(map[string]any{"service": service, "method": method, "params": params, "options": nil})
	if err != nil {
		return nil, devmsg.Own(op + ": cannot encode request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.d.base.String()+"/rpc.php", bytes.NewReader(payload))
	if err != nil {
		return nil, devmsg.Own(op + ": cannot create request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.GetBody = nil
	client := *s.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, stageUnknown(ctx, op, "request interrupted", stageCause(err))
	}
	defer resp.Body.Close()
	var status *httpx.StatusError
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status = &httpx.StatusError{Code: resp.StatusCode}
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, stagingReplyLimit+1))
	if readErr != nil || len(body) > stagingReplyLimit {
		if status != nil && resp.StatusCode < 500 {
			return nil, devmsg.Wrap(op, status)
		}
		return nil, stageUnknown(ctx, op, "incomplete acknowledgment", stageCause(readErr), statusError(status))
	}

	// Ignore extra fields, but reject ambiguous duplicate outcome members.
	// A valid null response is an acknowledgment for a mutation without data.
	members, ok := uniqueStageMembers(body, "response", "error")
	if ok && len(members["error"]) > 0 && !isStageNull(members["error"]) {
		fields, unique := uniqueStageMembers(members["error"], "code", "message")
		var code int
		var message string
		if (len(members["response"]) == 0 || isStageNull(members["response"])) &&
			unique && len(fields["code"]) > 0 && !isStageNull(fields["code"]) &&
			json.Unmarshal(fields["code"], &code) == nil &&
			(len(fields["message"]) == 0 || json.Unmarshal(fields["message"], &message) == nil) {
			if status != nil {
				return nil, &stagingRefusal{op: op, code: code, status: status}
			}
			return nil, devmsg.Own(fmt.Sprintf("%s: RPC code %d", op, code))
		}
		ok = false
	}
	if status != nil {
		if resp.StatusCode < 500 {
			return nil, devmsg.Wrap(op, status)
		}
		return nil, stageUnknown(ctx, op, "unconfirmed acknowledgment", status)
	}
	if !ok || len(members["response"]) == 0 {
		return nil, stageUnknown(ctx, op, "invalid or missing acknowledgment")
	}
	return members["response"], nil
}

func isStageNull(value json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(value), []byte("null"))
}

// uniqueStageMembers validates a complete JSON object and extracts only its
// named members. Duplicate recognized names (including case variants accepted
// by encoding/json) cannot establish a definite outcome.
func uniqueStageMembers(data []byte, names ...string) (map[string]json.RawMessage, bool) {
	if !json.Valid(data) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return nil, false
	}
	result := make(map[string]json.RawMessage)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, false
		}
		var val json.RawMessage
		if dec.Decode(&val) != nil {
			return nil, false
		}
		for _, name := range names {
			if strings.EqualFold(key.(string), name) {
				if _, exists := result[name]; exists {
					return nil, false
				}
				result[name] = val
			}
		}
	}
	return result, true
}

func stagedUUID(ctx context.Context, response json.RawMessage) (string, error) {
	fields, ok := uniqueStageMembers(response, "uuid")
	var id string
	if ok && json.Unmarshal(fields["uuid"], &id) == nil && validStagedUUID(id) {
		return id, nil
	}
	return "", stageUnknown(ctx, "CertificateMgmt.set", "didn't return the new certificate's ID")
}

func validStagedUUID(id string) bool {
	if len(id) != 36 || strings.EqualFold(id, newUUID) {
		return false
	}
	for i := range len(id) {
		ch := id[i]
		switch i {
		case 8, 13, 18, 23:
			if ch != '-' {
				return false
			}
		default:
			if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F') {
				return false
			}
		}
	}
	return true
}

func statusError(status *httpx.StatusError) error {
	if status == nil {
		return nil
	}
	return status
}

// Retain known cancellation/connection sentinels without keeping arbitrary
// transport errors, URLs, request bodies or device text in the error tree.
func stageCause(err error) error {
	if err == nil {
		return nil
	}
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, syscall.ECONNRESET} {
		if errors.Is(err, cause) {
			return cause
		}
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return stagingTimeout{}
	}
	return devmsg.Own("request or response failed")
}

type stagingTimeout struct{}

func (stagingTimeout) Error() string   { return "request timed out" }
func (stagingTimeout) Timeout() bool   { return true }
func (stagingTimeout) Temporary() bool { return false }

func stageUnknown(ctx context.Context, op, reason string, causes ...error) error {
	return devmsg.Wrap(op+" "+reason, errors.Join(append([]error{certpush.ErrOutcomeUnknown, ctx.Err()}, causes...)...))
}

// stagingRefusal carries only the numeric RPC and HTTP codes, preserving
// errors.As for the status without storing the original response text.
type stagingRefusal struct {
	op     string
	code   int
	status *httpx.StatusError
}

func (e *stagingRefusal) Error() string {
	return fmt.Sprintf("%s: HTTP %d (RPC code %d)", e.op, e.status.Code, e.code)
}
func (e *stagingRefusal) SafeError() string { return e.Error() }
func (e *stagingRefusal) Unwrap() error     { return e.status }
