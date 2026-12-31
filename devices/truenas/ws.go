package truenas

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/net/websocket"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// errNoWebSocketAPI means the server answered the WebSocket upgrade for
// /api/current with an error status: a TrueNAS release before 25.04.
var errNoWebSocketAPI = errors.New("no WebSocket JSON-RPC API at /api/current (TrueNAS before 25.04)")

// wsAPI is the JSON-RPC 2.0 over WebSocket API (TrueNAS 25.04 and later),
// endpoint wss://<host>/api/current. One connection is kept for the whole run
// because authentication belongs to the connection.
type wsAPI struct {
	d    *Device
	conn *websocket.Conn
	next int
	stop func() bool
	// jobStreamInterrupted is owned by the sequential RPC caller.
	jobStreamInterrupted bool
}

func (d *Device) dialWS(ctx context.Context) (*wsAPI, error) {
	u := *d.base
	u.Scheme = "wss"
	u.Path = strings.TrimRight(u.Path, "/") + "/api/current"
	u.RawQuery, u.Fragment = "", ""
	origin := *d.base
	origin.Path, origin.RawQuery, origin.Fragment = "", "", ""
	cfg, err := websocket.NewConfig(u.String(), origin.String())
	if err != nil {
		return nil, err
	}
	cfg.TlsConfig = &tls.Config{InsecureSkipVerify: d.cfg.Insecure} //nolint:gosec // explicit opt-in
	conn, err := cfg.DialContext(ctx)
	if err != nil {
		var de *websocket.DialError
		if errors.As(err, &de) && errors.Is(de.Err, websocket.ErrBadStatus) {
			return nil, errNoWebSocketAPI
		}
		return nil, fmt.Errorf("WebSocket connect: %w", safeWSCause(err))
	}
	conn.MaxPayloadBytes = wsReplyLimit
	w := &wsAPI{d: d, conn: conn}
	// Unblock reads and writes when the context ends.
	w.stop = context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	var ok bool
	if err := w.call(ctx, "auth.login_with_api_key", []any{d.cfg.APIKey}, &ok); err != nil {
		w.close()
		return nil, fmt.Errorf("login: %w", err)
	}
	if !ok {
		w.close()
		return nil, fmt.Errorf("login: API key rejected")
	}
	return w, nil
}

func (w *wsAPI) close() {
	if w.stop != nil {
		w.stop()
	}
	_ = w.conn.SetDeadline(time.Now().Add(time.Second))
	_ = w.conn.Close()
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    *struct {
		Reason string `json:"reason"`
	} `json:"data"`
}

// SafeError is the error without the device's words, for devmsg.Upload.
func (e *rpcError) SafeError() string { return fmt.Sprintf("JSON-RPC error code %d", e.Code) }

func (e *rpcError) Error() string {
	if e.Data != nil && e.Data.Reason != "" {
		return devmsg.Short(e.Data.Reason)
	}
	return fmt.Sprintf("%s (code %d)", devmsg.Short(e.Message), e.Code)
}

// call sends one JSON-RPC request exactly once. A stream interrupted
// after beginning a write may have dispatched some or all of the frame;
// no transport-level automatic retry is safe.
func (w *wsAPI) call(ctx context.Context, method string, params []any, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w.jobStreamInterrupted {
		return devmsg.Own("WebSocket stream is no longer usable")
	}
	w.next++
	id := w.next
	if params == nil {
		params = []any{}
	}
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}
	problem := func(err error) error {
		w.jobStreamInterrupted = true
		if writeRPC(method) {
			return wsUnknown(ctx, method, err)
		}
		return fmt.Errorf("%s: %w", method, errors.Join(safeWSCause(err), ctx.Err()))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := websocket.JSON.Send(w.conn, req); err != nil {
		return problem(err)
	}
	for skipped := 0; skipped < 256; skipped++ {
		var raw []byte
		if err := websocket.Message.Receive(w.conn, &raw); err != nil {
			return problem(err)
		}
		result, refusal, skip, valid := decodeRPCResponse(raw, id)
		if !valid {
			return problem(devmsg.Own("invalid JSON-RPC receipt"))
		}
		if skip {
			continue
		}
		if refusal != nil {
			if writeRPC(method) {
				// TrueNAS documents -32001 as execution failure, not
				// proof that the method never ran. Only standard
				// pre-execution errors establish a definite refusal.
				// https://api.truenas.com/v25.10/jsonrpc.html
				switch refusal.Code {
				case -32700, -32600, -32601, -32602, -32000:
					return fmt.Errorf("%s: %w", method, rpcMutationRefusal{refusal})
				default:
					return wsUnknown(ctx, method, refusal)
				}
			}
			return fmt.Errorf("%s: %w", method, refusal)
		}
		if out != nil && json.Unmarshal(result, out) != nil {
			return problem(devmsg.Own("invalid JSON-RPC result"))
		}
		return nil
	}
	return problem(devmsg.Own("too many unrelated RPC responses"))
}

// waitJob polls core.get_jobs until the job ends, for up to JobTimeout, and
// returns its result.
func (w *wsAPI) waitJob(ctx context.Context, id int) (result json.RawMessage, resultErr error) {
	filter := []any{[]any{[]any{"id", "=", id}}}
	job, cancel := context.WithTimeout(ctx, w.d.cfg.JobTimeout)
	defer cancel()
	// A blocked WebSocket RPC doesn't observe a context on its own.
	// Interrupt both reads and writes once the job ends. Stop the
	// callback before canceling a successful job so the connection stays usable.
	state := ""
	done := make(chan struct{})
	stop := context.AfterFunc(job, func() {
		_ = w.conn.SetDeadline(time.Now())
		close(done)
	})
	defer func() {
		if !stop() {
			<-done
			// This is independent of the returned result: a definite
			// refusal can race the deadline, and must remain a refusal.
			w.jobStreamInterrupted = true
		}
		if resultErr == nil {
			// A deadline racing with a terminal reply still invalidates
			// this stream; report it so the next operation reconnects.
			if expired := jobPollContextError(ctx, job, id, state, w.d.cfg.JobTimeout); expired != nil {
				result, resultErr = nil, expired
			}
		}
	}()
	for {
		var jobs []jobReceipt
		err := w.call(job, "core.get_jobs", filter, &jobs)
		var replyState, replyError string
		if err == nil && len(jobs) == 1 && jobs[0].ID == id {
			replyState, replyError = jobs[0].State, jobs[0].Error
		}
		if err != nil {
			if stop := jobPollContextError(ctx, job, id, state, w.d.cfg.JobTimeout); stop != nil {
				return nil, stop
			}
			return nil, err
		}
		if len(jobs) > 1 || (len(jobs) == 1 && jobs[0].ID != id) {
			return nil, malformedJobReceipt(id)
		}
		if replyState == "SUCCESS" && replyError != "" {
			return nil, malformedJobReceipt(id)
		}
		if stop := jobPollResult(ctx, job, id, state, w.d.cfg.JobTimeout, replyState, "", nil); stop != nil {
			return nil, stop
		}
		state = replyState
		if state == "SUCCESS" {
			return jobs[0].Result, nil
		}
		select {
		case <-job.Done():
			return nil, jobPollContextError(ctx, job, id, state, w.d.cfg.JobTimeout)
		case <-time.After(w.d.cfg.pollEvery):
		}
	}
}

func (w *wsAPI) importCert(ctx context.Context, name string, fullchain, key []byte) (int, error) {
	var jobID int
	err := w.call(ctx, "certificate.create", []any{map[string]any{"create_type": "CERTIFICATE_CREATE_IMPORTED", "name": name, "certificate": string(fullchain), "privatekey": string(key)}}, &jobID)
	if err != nil {
		if errors.Is(err, certpush.ErrOutcomeUnknown) && httpx.ConnectionDropped(err) && ctx.Err() == nil {
			// Names are generated uniquely per attempt. Only the new
			// authenticated WebSocket may reconcile a lost create reply.
			w.close()
			next, e := w.d.dialWS(ctx)
			if e != nil {
				return 0, err
			}
			*w = *next
			id, e := w.lookupCreated(ctx, name)
			if e == nil {
				return id, nil
			}
			return 0, err
		}
		return 0, err
	}
	if jobID <= 0 {
		return 0, wsUnknown(ctx, "certificate.create returned no positive job ID", nil)
	}
	res, err := w.waitJob(ctx, jobID)
	if err != nil {
		if definitiveJobRefusal(err) {
			return 0, err
		}
		step := "truenas: certificate.create job not confirmed"
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			step = fmt.Sprintf("truenas: job %d not finished after %s", jobID, w.d.cfg.JobTimeout)
		}
		return 0, devmsg.OutcomeUnknown(step, safeWSCause(err))
	}
	observed, complete, valid := createdJobReceipt(res, name)
	if !valid {
		return 0, wsUnknown(ctx, "certificate.create job returned conflicting object metadata", nil)
	}
	if complete {
		return observed, nil
	}
	id, err := w.lookupCreated(ctx, name)
	if err != nil {
		return 0, devmsg.OutcomeUnknown("truenas: imported but could not find it", safeWSCause(err))
	}
	if observed > 0 && id != observed {
		return 0, wsUnknown(ctx, "certificate.create lookup conflicts with job ID", nil)
	}
	return id, nil
}

func (w *wsAPI) lookupCreated(ctx context.Context, name string) (int, error) {
	var found []certEntry
	filter := []any{[]any{[]any{"name", "=", name}}, map[string]any{"select": []string{"id", "name"}}}
	if err := w.call(ctx, "certificate.query", filter, &found); err != nil {
		return 0, devmsg.Wrap("imported but could not find it", err)
	}
	return importedCertID(name, found)
}

func (w *wsAPI) setUICert(ctx context.Context, id int) error {
	var raw json.RawMessage
	if e := w.call(ctx, "system.general.update", []any{map[string]int{"ui_certificate": id}}, &raw); e != nil {
		return e
	}
	if !confirmedUIResult(raw, id) {
		return wsUnknown(ctx, "web UI binding response did not confirm the requested certificate", nil)
	}
	return nil
}

func (w *wsAPI) listCerts(ctx context.Context) ([]certEntry, error) {
	var all []certEntry
	// select keeps the private keys out of the answer.
	err := w.call(ctx, "certificate.query", []any{[]any{}, map[string]any{"select": []string{"id", "name"}}}, &all)
	return all, err
}

func (w *wsAPI) deleteCert(ctx context.Context, id int) error {
	var jobID int
	if err := w.call(ctx, "certificate.delete", []any{id}, &jobID); err != nil {
		return err
	}
	if jobID <= 0 {
		return wsUnknown(ctx, "certificate.delete returned no positive job ID", nil)
	}
	res, err := w.waitJob(ctx, jobID)
	if err != nil {
		return wsUnknown(ctx, "certificate.delete job not confirmed", err)
	}
	// The documented job result is true for a successful deletion.
	// https://api.truenas.com/v25.10.0/api_methods_certificate.delete.html
	if string(res) != "true" {
		return wsUnknown(ctx, "certificate.delete result did not confirm deletion", nil)
	}
	return nil
}

func (w *wsAPI) restartUI(ctx context.Context) error {
	var raw json.RawMessage
	if e := w.call(ctx, "system.general.ui_restart", nil, &raw); e != nil {
		return e
	}
	if string(raw) != "null" {
		return wsUnknown(ctx, "restart response did not confirm initiation", nil)
	}
	return nil
}
