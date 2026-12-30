package synology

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

// importCertificate sends the mutation once and requires a complete DSM
// acknowledgement. A lost or inconclusive response is not a refusal: DSM
// may already have replaced the certificate. Don't retain the raw response
// or any transport error that may include the session-bearing request URL.
func (d *Device) importCertificate(req *http.Request) error {
	if err := req.Context().Err(); err != nil {
		return err
	}
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// The POST contains a private key. No redirect or request-body replay.
	req.GetBody = nil
	resp, err := client.Do(req)
	if err != nil {
		cause := importSafeCause(err)
		reason := "network error"
		if cause != nil {
			reason = devmsg.Safe(cause)
		}
		return importUnknown(req.Context(), reason, cause)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode < 200 || resp.StatusCode >= 500 {
			return importUnknown(req.Context(), status.SafeError(), status)
		}
		return status
	}
	const maxReply = 8 << 20 // same response limit as httpx.Do, but detect overflow
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return importUnknown(req.Context(), "unreadable response", importSafeCause(err))
	}
	if len(data) > maxReply {
		return importUnknown(req.Context(), "response exceeded size limit", nil)
	}
	var r struct {
		Success *bool `json:"success"`
		Error   *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &r); err != nil || r.Success == nil || (*r.Success && r.Error != nil) || !uniqueImportMembers(data) {
		return importUnknown(req.Context(), "unexpected answer", nil)
	}
	if !*r.Success {
		code := 0
		if r.Error != nil {
			code = r.Error.Code
		}
		return devmsg.Own(fmt.Sprintf("DSM error code %d%s", code, commonHint(code)))
	}
	return nil
}

// The struct decoder accepts duplicate keys (including case-folded aliases),
// which can conceal contradictory import outcomes. Check only recognized
// top-level fields here; unrelated and nested fields retain their behavior.
func uniqueImportMembers(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	var successSeen, errorSeen bool
	var value json.RawMessage
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := tok.(string)
		if !ok {
			return false
		}
		switch {
		case strings.EqualFold(key, "success"):
			if successSeen {
				return false
			}
			successSeen = true
		case strings.EqualFold(key, "error"):
			if errorSeen {
				return false
			}
			errorSeen = true
		}
		if err := dec.Decode(&value); err != nil {
			return false
		}
	}
	tok, err := dec.Token()
	return err == nil && tok == json.Delim('}')
}

// A buffered ambiguous reply can arrive after cancellation even when the
// transport reports another cause or none. Preserve the caller's safe marker
// alongside the existing safe cause without changing the fixed diagnostic.
func importUnknown(ctx context.Context, reason string, cause error) error {
	if marker := ctx.Err(); marker != nil && !errors.Is(cause, marker) {
		cause = errors.Join(cause, marker)
	}
	return &importUnconfirmed{reason: reason, cause: cause}
}

type importUnconfirmed struct {
	reason string
	cause  error
}

func (e *importUnconfirmed) Error() string {
	return e.reason + "; the reply did not confirm the change, check the certificate before retrying"
}

func (e *importUnconfirmed) SafeError() string { return e.Error() }

func (e *importUnconfirmed) Unwrap() []error {
	errs := []error{certpush.ErrOutcomeUnknown}
	if e.cause != nil {
		errs = append(errs, e.cause)
	}
	return errs
}

// Preserve known classification markers without retaining the original
// request error (which may embed private material even in a nested cause).
func importSafeCause(err error) error {
	for _, marker := range []error{
		context.Canceled, context.DeadlineExceeded,
		io.ErrUnexpectedEOF, io.EOF, net.ErrClosed, syscall.ECONNRESET,
	} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return importTimeout{}
	}
	return nil
}

type importTimeout struct{}

func (importTimeout) Error() string   { return "timed out" }
func (importTimeout) Timeout() bool   { return true }
func (importTimeout) Temporary() bool { return true }
