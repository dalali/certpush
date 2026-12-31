package truenas

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"golang.org/x/net/websocket"
)

const wsReplyLimit = 8 << 20

type safeWSTimeout struct{}

func (safeWSTimeout) Error() string   { return "timed out" }
func (safeWSTimeout) Timeout() bool   { return true }
func (safeWSTimeout) Temporary() bool { return false }

// Keep typed cancellation/transport evidence but never expose raw RPC, URL,
// TLS certificate, or endpoint data through the public error tree.
func safeWSCause(err error) error {
	if err == nil {
		return nil
	}
	var dial *websocket.DialError
	if errors.As(err, &dial) && dial != nil && dial.Err != nil {
		err = dial.Err
	}
	var facts []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var status *httpx.StatusError
	if errors.As(err, &status) && status != nil {
		facts = append(facts, &httpx.StatusError{Code: status.Code})
	}
	var trust *tls.CertificateVerificationError
	if errors.As(err, &trust) && trust != nil {
		facts = append(facts, &tls.CertificateVerificationError{Err: devmsg.Own("TLS certificate verification failed")})
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, safeWSTimeout{})
	}
	var rpc *rpcError
	if errors.As(err, &rpc) && rpc != nil {
		facts = append(facts, &rpcError{Code: rpc.Code})
	}
	if len(facts) == 0 {
		return devmsg.Own("WebSocket request or response did not complete")
	}
	return errors.Join(facts...)
}

func writeRPC(method string) bool {
	switch method {
	case "certificate.create", "system.general.update", "certificate.delete", "system.general.ui_restart":
		return true
	default:
		return false
	}
}

func wsUnknown(ctx context.Context, step string, err error) error {
	return devmsg.OutcomeUnknown("truenas: "+step, errors.Join(safeWSCause(err), ctx.Err()))
}

// Reject duplicates at all levels, including Unicode case-fold aliases that
// encoding/json would otherwise merge. Require one complete UTF-8 document.
func uniqueRPCJSON(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 64 {
			return false
		}
		tok, e := d.Token()
		if e != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				t, e := d.Token()
				k, ok := t.(string)
				if e != nil || !ok {
					return false
				}
				fold := strings.Map(func(r rune) rune {
					min := r
					for n := unicode.SimpleFold(r); n != r; n = unicode.SimpleFold(n) {
						if n < min {
							min = n
						}
					}
					return min
				}, k)
				if seen[fold] || !walk(depth+1) {
					return false
				}
				seen[fold] = true
			}
			t, e := d.Token()
			return e == nil && t == json.Delim('}')
		case json.Delim('['):
			for d.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			t, e := d.Token()
			return e == nil && t == json.Delim(']')
		default:
			_, delim := tok.(json.Delim)
			return !delim
		}
	}
	if !walk(0) {
		return false
	}
	_, e := d.Token()
	return e == io.EOF
}

func decodeRPCResponse(raw []byte, id int) (result json.RawMessage, refusal *rpcError, skip, valid bool) {
	if !uniqueRPCJSON(raw) {
		return
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return
	}
	for k := range obj {
		switch k {
		case "jsonrpc", "id", "result", "error", "method", "params":
		default:
			return
		}
	}
	var version string
	if json.Unmarshal(obj["jsonrpc"], &version) != nil || version != "2.0" {
		return
	}
	if _, ok := obj["id"]; !ok {
		var method string
		if json.Unmarshal(obj["method"], &method) == nil && method != "" && obj["result"] == nil && obj["error"] == nil {
			return nil, nil, true, true
		}
		return
	}
	var got int
	if bytes.Equal(bytes.TrimSpace(obj["id"]), []byte("null")) || json.Unmarshal(obj["id"], &got) != nil {
		return
	}
	if got != id {
		return nil, nil, true, true
	}
	data, hasResult := obj["result"]
	rawError, hasError := obj["error"]
	if hasResult == hasError || obj["method"] != nil || obj["params"] != nil {
		return
	}
	if hasResult {
		return data, nil, false, true
	}
	var errObj map[string]json.RawMessage
	if json.Unmarshal(rawError, &errObj) != nil || errObj == nil {
		return
	}
	for k := range errObj {
		switch k {
		case "code", "message", "data":
		default:
			return
		}
	}
	if rpcErrorContradiction(errObj["data"]) {
		return
	}
	var code int
	var message string
	if bytes.Equal(bytes.TrimSpace(errObj["code"]), []byte("null")) || json.Unmarshal(errObj["code"], &code) != nil || json.Unmarshal(errObj["message"], &message) != nil {
		return
	}
	return nil, &rpcError{Code: code}, false, true
}

// The protocol allows structured error.data, including diagnostics.
// A positive result/status inside such a frame contradicts a refusal;
// the contents are never displayed.
func rpcErrorContradiction(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return true
	}
	var check func(any) bool
	check = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				switch strings.ToLower(k) {
				case "success":
					if c == true {
						return true
					}
				case "result":
					if c != nil && c != false {
						return true
					}
				case "status", "httpstatus", "http_status", "statuscode", "status_code":
					switch val := c.(type) {
					case json.Number:
						n, e := val.Int64()
						if e == nil && n >= 200 && n < 300 {
							return true
						}
					case string:
						val = strings.ToLower(strings.TrimSpace(val))
						if val == "success" || val == "ok" || val == "completed" {
							return true
						}
						n, e := strconv.Atoi(val)
						if e == nil && n >= 200 && n < 300 {
							return true
						}
					}
				}
				if check(c) {
					return true
				}
			}
		case []any:
			for _, child := range x {
				if check(child) {
					return true
				}
			}
		}
		return false
	}
	return check(v)
}

func confirmedUIResult(raw json.RawMessage, want int) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil || jsonEmbeddedFailure(raw) {
		return false
	}
	v := obj["ui_certificate"]
	var id int
	if json.Unmarshal(v, &id) == nil && id == want {
		return true
	}
	var entry map[string]json.RawMessage
	return json.Unmarshal(v, &entry) == nil && json.Unmarshal(entry["id"], &id) == nil && id == want
}

// A job can omit its created object, in which case an exact read-only
// lookup is needed. Explicit wrong name/invalid ID is contradictory,
// not a reason to replace the observed identity with a guessed one.
func createdJobReceipt(raw json.RawMessage, name string) (id int, complete, valid bool) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return 0, false, true
	}
	var obj map[string]json.RawMessage
	if !uniqueRPCJSON(raw) || json.Unmarshal(raw, &obj) != nil || obj == nil || jsonEmbeddedFailure(raw) {
		return 0, false, false
	}
	if v, exists := obj["id"]; exists {
		if json.Unmarshal(v, &id) != nil || id <= 0 {
			return 0, false, false
		}
	}
	if v, exists := obj["name"]; exists {
		var got string
		if json.Unmarshal(v, &got) != nil || got != name {
			return 0, false, false
		}
		return id, id > 0, true
	}
	return id, false, true
}

type jobReceipt struct {
	ID     int
	State  string
	Error  string
	Result json.RawMessage
}

func (j *jobReceipt) UnmarshalJSON(raw []byte) error {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil || json.Unmarshal(obj["id"], &j.ID) != nil || j.ID <= 0 || json.Unmarshal(obj["state"], &j.State) != nil || j.State == "" {
		return devmsg.Own("invalid matching job record")
	}
	if v := obj["error"]; v != nil && json.Unmarshal(v, &j.Error) != nil {
		return devmsg.Own("invalid job error field")
	}
	j.Result = obj["result"]
	if j.State == "SUCCESS" && jsonEmbeddedFailure(raw) {
		return devmsg.Own("contradictory successful job record")
	}
	return nil
}
func (c *certEntry) UnmarshalJSON(raw []byte) error {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil || jsonEmbeddedFailure(raw) || json.Unmarshal(obj["id"], &c.ID) != nil || c.ID <= 0 || json.Unmarshal(obj["name"], &c.Name) != nil || c.Name == "" {
		return devmsg.Own("invalid certificate lookup record")
	}
	return nil
}
func malformedJobReceipt(id int) error {
	return fmt.Errorf("job %d response did not confirm a matching result", id)
}

func definitiveJobRefusal(e error) bool {
	var r jobPollRefusal
	return errors.As(e, &r)
}

type rpcMutationRefusal struct{ *rpcError }

func (e rpcMutationRefusal) Unwrap() error { return e.rpcError }
func (rpcMutationRefusal) DeviceRefused()  {}

type restMutationRefusal struct{ *httpx.StatusError }

func (e restMutationRefusal) Unwrap() error { return e.StatusError }
func (restMutationRefusal) DeviceRefused()  {}
