package truenas

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

func (r *restAPI) call(ctx context.Context, method, path string, body, out any) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	var rd io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return devmsg.Own("truenas: could not encode REST request")
		}
		rd = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, r.d.base.String()+"/api/v2.0"+path, rd)
	if e != nil {
		return devmsg.Own("truenas: could not construct REST request")
	}
	req.Header.Set("Authorization", "Bearer "+r.d.cfg.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	write := method != http.MethodGet
	client := *r.d.client
	var connected atomic.Bool
	if write {
		req.GetBody = nil
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}))
	}
	op := "REST read"
	switch method {
	case http.MethodPost:
		op = "REST certificate create"
	case http.MethodPut:
		op = "REST UI binding"
	case http.MethodDelete:
		op = "REST certificate delete"
	}
	unknown := func(cause error) error { return wsUnknown(ctx, op, cause) }
	if e := ctx.Err(); e != nil {
		return e
	}
	resp, e := client.Do(req)
	if e != nil {
		tr := client.Transport
		if tr == nil {
			tr = http.DefaultTransport
		}
		_, standard := tr.(*http.Transport)
		if write && (!standard || connected.Load()) {
			return unknown(e)
		}
		return fmt.Errorf("truenas: %s: %w", op, errors.Join(safeWSCause(e), ctx.Err()))
	}
	defer resp.Body.Close()
	status := &httpx.StatusError{Code: resp.StatusCode}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if !write {
			return status
		}
		if resp.StatusCode < 400 || resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429 {
			return unknown(status)
		}
		raw, e := io.ReadAll(io.LimitReader(resp.Body, wsReplyLimit+1))
		if e != nil || len(raw) > wsReplyLimit || (resp.ContentLength > 0 && int64(len(raw)) != resp.ContentLength) {
			return unknown(errors.Join(status, e))
		}
		trim := bytes.TrimSpace(raw)
		media := strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]))
		if (media == "application/json" || strings.HasSuffix(media, "+json") || (len(trim) > 0 && (trim[0] == '{' || trim[0] == '['))) && (!uniqueRPCJSON(trim) || jsonPositiveRefusal(trim)) {
			return unknown(status)
		}
		return restMutationRefusal{status}
	}
	if write && resp.StatusCode != 200 && resp.StatusCode != 201 && resp.StatusCode != 204 && !(method == http.MethodPost && resp.StatusCode == 202) {
		return unknown(status)
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, wsReplyLimit+1))
	trim := bytes.TrimSpace(raw)
	if e != nil || len(raw) > wsReplyLimit || (resp.ContentLength > 0 && int64(len(raw)) != resp.ContentLength) || (resp.StatusCode == 204 && len(trim) > 0) || (len(trim) > 0 && !uniqueRPCJSON(trim)) {
		if write {
			return unknown(errors.Join(status, e))
		}
		return fmt.Errorf("truenas: invalid REST read receipt: %w", errors.Join(status, safeWSCause(e)))
	}
	if write && jsonEmbeddedFailure(trim) {
		return unknown(status)
	}
	if out != nil && method == http.MethodPut && len(trim) == 0 {
		if rawOut, ok := out.(*json.RawMessage); ok {
			*rawOut = nil
			return nil
		}
	}
	if out != nil {
		if len(trim) == 0 || json.Unmarshal(trim, out) != nil {
			if write {
				return unknown(status)
			}
			return devmsg.Own("truenas: REST read returned no valid result")
		}
	}
	return nil
}

// A valid negative HTTP status must not carry positive result evidence.
func jsonPositiveRefusal(raw []byte) bool {
	var value any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&value) != nil {
		return true
	}
	switch v := value.(type) {
	case json.Number:
		return true
	case []any:
		return len(v) > 0
	case map[string]any:
		for k, child := range v {
			switch strings.ToLower(k) {
			case "success":
				if child != false {
					return true
				}
			case "error", "errors", "message", "reason", "errno", "code":
				// Known scalar negative metadata only; nested opaque
				// structures cannot safely establish a refusal.
				switch child.(type) {
				case nil, string, json.Number:
				default:
					return true
				}
			case "status", "status_code", "http_status":
				switch s := child.(type) {
				case json.Number:
					n, e := s.Int64()
					if e != nil || n < 400 || n >= 500 || n == 408 || n == 429 {
						return true
					}
				case string:
					if !strings.EqualFold(s, "failed") && !strings.EqualFold(s, "error") && !strings.EqualFold(s, "refused") {
						return true
					}
				default:
					return true
				}
			default:
				return true
			}
		}
	default:
		return value != nil
	}
	return false
}

// Treat explicit embedded failure in an HTTP-success receipt as ambiguous;
// never display response text. The REST API legitimately returns an empty
// 200 and an empty object for a completed binding.
func jsonEmbeddedFailure(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	var value any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&value) != nil {
		return true
	}
	var fail func(any) bool
	fail = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				switch strings.ToLower(k) {
				case "error", "errors":
					switch m := child.(type) {
					case nil:
					case string:
						if m != "" {
							return true
						}
					case []any:
						if len(m) > 0 {
							return true
						}
					case map[string]any:
						if len(m) > 0 {
							return true
						}
					default:
						return true
					}
				case "success":
					if child != true {
						return true
					}
				case "status_code", "statuscode", "http_status", "httpstatus":
					var code int64
					switch v := child.(type) {
					case json.Number:
						n, e := v.Int64()
						if e != nil {
							return true
						}
						code = n
					case string:
						n, e := strconv.ParseInt(strings.TrimSpace(v), 10, 32)
						if e != nil {
							return true
						}
						code = n
					default:
						return true
					}
					if code != 200 && code != 201 && code != 204 {
						return true
					}
				case "status":
					switch v := child.(type) {
					case json.Number:
						n, e := v.Int64()
						if e != nil || (n != 200 && n != 201 && n != 204) {
							return true
						}
					case string:
						t := strings.ToLower(strings.TrimSpace(v))
						if t == "error" || t == "failed" || t == "failure" || t == "refused" {
							return true
						}
						if n, e := strconv.ParseInt(t, 10, 32); e == nil && n != 200 && n != 201 && n != 204 {
							return true
						}
					case nil:
					default:
						return true
					}
				}
				if fail(child) {
					return true
				}
			}
		case []any:
			for _, c := range x {
				if fail(c) {
					return true
				}
			}
		}
		return false
	}
	return fail(value)
}
