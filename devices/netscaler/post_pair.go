package netscaler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// The running server pair already names the new files. Even an explicit
// refusal of a later operation is not a refusal of the whole install.
func postPairFailure(ctx context.Context, stage string, err error) error {
	change := pairDiagnostic("netscaler: server pair was updated; "+stage, safePairCause(err))
	return pairUnconfirmed(ctx, change, nil, "current and staged files stay; inspect the chain and saved configuration before retrying")
}

// The documented single-resource POST response is 201 for adds and 200
// for link/unlink/save. Accept an empty documented receipt, but reject
// an error code, contradictory severity, or ambiguous nonempty envelope.
// https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/api-reference/configuration/systemfile.html
// https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/api-reference/configuration/sslcertkey.html
// https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/api-reference/configuration/nsconfig.html
func postPairReceipt(status, expected int, data []byte) error {
	if status != expected {
		if status >= 300 && status < 400 {
			return &httpx.StatusError{Code: status}
		}
		envelope, ok := decodeNitroEnvelope(data, false)
		refused := ok && envelope.failure() && ((status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests) || status == 599)
		return pairReceipt{status: status, code: pairNitroCode(data), verifiedRefusal: refused}
	}
	// The operation reference specifies the success status and no
	// required response payload. Retain the existing status-only receipt
	// only when its body is genuinely empty.
	if len(data) == 0 {
		return nil
	}
	envelope, ok := decodeNitroEnvelope(data, false)
	if !ok || !envelope.success(true) {
		return pairReceipt{status: status, code: pairNitroCode(data)}
	}
	return nil
}

// Only single-operation result fields are documented for this path.
// A resource representation is permitted on GET only. A batch/mixed
// result or another field cannot establish a single successful write.
// https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/error-and-exception-handling.html
type nitroEnvelope struct {
	code     *int
	severity *string
	message  *string
	resource json.RawMessage
}

func decodeNitroEnvelope(data []byte, allowResource bool) (nitroEnvelope, bool) {
	var out nitroEnvelope
	if !uniquePairFields(data, "errorcode", "severity", "message", "sslcertkey") {
		return out, false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return out, false
	}
	for name, value := range fields {
		switch {
		case strings.EqualFold(name, "errorcode"):
			if json.Unmarshal(value, &out.code) != nil || out.code == nil {
				return out, false
			}
		case strings.EqualFold(name, "severity"):
			if json.Unmarshal(value, &out.severity) != nil || out.severity == nil {
				return out, false
			}
		case strings.EqualFold(name, "message"):
			if json.Unmarshal(value, &out.message) != nil || out.message == nil {
				return out, false
			}
		case allowResource && strings.EqualFold(name, "sslcertkey"):
			out.resource = value
		default:
			return out, false
		}
	}
	return out, true
}

func (e nitroEnvelope) success(requireCode bool) bool {
	if e.code == nil {
		// A GET resource representation may omit the wrapper entirely.
		return !requireCode && e.severity == nil && e.message == nil
	}
	return *e.code == 0 && (e.severity == nil || strings.EqualFold(*e.severity, "NONE"))
}

func (e nitroEnvelope) failure() bool {
	return e.code != nil && *e.code != 0 && len(e.resource) == 0 &&
		(e.severity == nil || strings.EqualFold(*e.severity, "ERROR"))
}

func (e nitroEnvelope) missing() bool {
	return e.failure() && isMissing(*e.code)
}

// Check only the receipt for the specific requested certificate-key
// resource before or after the primary pair change. Do not expand
// ownership or search the inventory for other intermediate names.
func (d *Device) getCertKey(ctx context.Context, name string) (*certKey, error) {
	return d.lookupCertKey(ctx, name, false)
}

// Readback may positively establish nonapplication only from the same
// strict receipt as a normal lookup. An actual empty list or incomplete
// record still provides no file evidence, not authoritative absence.
func (d *Device) lookupCertKey(ctx context.Context, name string, readback bool) (*certKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.base.String()+"/nitro/v1/config/sslcertkey/"+url.PathEscape(name), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-NITRO-USER", d.cfg.Username)
	req.Header.Set("X-NITRO-PASS", d.cfg.Password)
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if err := ctx.Err(); !readback && err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPairReply+1))
	status := &httpx.StatusError{Code: resp.StatusCode}
	if err != nil {
		return nil, errors.Join(status, err)
	}
	if len(data) > maxPairReply || (resp.ContentLength > 0 && int64(len(data)) != resp.ContentLength) {
		return nil, status
	}
	// A missing code accompanied by a resource, success severity or
	// another contradictory field is not proof of absence.
	envelope, ok := decodeNitroEnvelope(data, true)
	if (resp.StatusCode == http.StatusNotFound || resp.StatusCode == 599) && ok && envelope.missing() {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, status
		}
		return nil, pairReceipt{status: resp.StatusCode, code: pairNitroCode(data)}
	}
	if !ok || !envelope.success(false) {
		return nil, pairReceipt{status: resp.StatusCode, code: pairNitroCode(data)}
	}
	var rows []json.RawMessage
	if json.Unmarshal(envelope.resource, &rows) != nil || rows == nil {
		return nil, errors.Join(status, devmsg.Own("invalid certificate-key lookup"))
	}
	if readback && len(rows) == 0 {
		return &certKey{CertKey: name}, nil
	}
	if len(rows) != 1 {
		return nil, errors.Join(status, devmsg.Own("invalid certificate-key lookup"))
	}
	ck, valid := singleCertKeyRecord(rows[0], name, readback)
	if !valid {
		return nil, errors.Join(status, devmsg.Own("invalid certificate-key lookup"))
	}
	return ck, nil
}

func singleCertKeyRecord(raw json.RawMessage, name string, allowIncomplete bool) (*certKey, bool) {
	if !uniquePairFields(raw, "certkey", "cert", "key", "linkcertkeyname") {
		return nil, false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, false
	}
	for field, value := range fields {
		switch {
		case strings.EqualFold(field, "certkey"), strings.EqualFold(field, "cert"), strings.EqualFold(field, "key"), strings.EqualFold(field, "linkcertkeyname"):
			// Null is not a documented string field; it must not silently
			// turn a link into an empty name.
			var text *string
			if json.Unmarshal(value, &text) != nil || text == nil {
				return nil, false
			}
		case strings.EqualFold(field, "errorcode"), strings.EqualFold(field, "severity"), strings.EqualFold(field, "error"), strings.EqualFold(field, "batchapi"), strings.EqualFold(field, "result"):
			return nil, false
		}
	}
	var ck certKey
	if json.Unmarshal(raw, &ck) != nil || ck.CertKey != name || (!allowIncomplete && ck.Cert == "") {
		return nil, false
	}
	return &ck, true
}
