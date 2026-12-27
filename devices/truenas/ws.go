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

	"github.com/dalali/certpush/internal/devmsg"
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
		return nil, fmt.Errorf("connect %s: %w", u.String(), err)
	}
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

// call sends one JSON-RPC request and waits for the answer with its id.
func (w *wsAPI) call(ctx context.Context, method string, params []any, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w.next++
	id := w.next
	if params == nil {
		params = []any{}
	}
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}
	if err := websocket.JSON.Send(w.conn, req); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	for {
		var resp struct {
			ID     *int            `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *rpcError       `json:"error"`
		}
		if err := websocket.JSON.Receive(w.conn, &resp); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%s: %w", method, err)
		}
		if resp.ID == nil || *resp.ID != id {
			continue // event notification or a stale answer
		}
		if resp.Error != nil {
			return fmt.Errorf("%s: %w", method, resp.Error)
		}
		if out != nil && len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, out); err != nil {
				return fmt.Errorf("%s: unexpected answer: %w", method, err)
			}
		}
		return nil
	}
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
		var jobs []struct {
			State  string          `json:"state"`
			Error  string          `json:"error"`
			Result json.RawMessage `json:"result"`
		}
		err := w.call(job, "core.get_jobs", filter, &jobs)
		if stop := jobPollContextError(ctx, job, id, state, w.d.cfg.JobTimeout); stop != nil {
			return nil, stop
		}
		if err != nil {
			return nil, err
		}
		state = ""
		if len(jobs) == 1 {
			state = jobs[0].State
			switch state {
			case "SUCCESS":
				return jobs[0].Result, nil
			case "FAILED", "ABORTED":
				return nil, devmsg.Said(fmt.Sprintf("job %d %s", id, strings.ToLower(state)), jobs[0].Error)
			}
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
	err := w.call(ctx, "certificate.create", []any{map[string]any{
		"create_type": "CERTIFICATE_CREATE_IMPORTED",
		"name":        name,
		"certificate": string(fullchain),
		"privatekey":  string(key),
	}}, &jobID)
	if err != nil {
		return 0, err
	}
	res, err := w.waitJob(ctx, jobID)
	if err != nil {
		return 0, err
	}
	var created certEntry
	if json.Unmarshal(res, &created) == nil && created.ID > 0 {
		return created.ID, nil
	}
	var found []certEntry
	filter := []any{[]any{[]any{"name", "=", name}}, map[string]any{"select": []string{"id", "name"}}}
	if err := w.call(ctx, "certificate.query", filter, &found); err != nil || len(found) == 0 {
		return 0, devmsg.Wrap("imported but could not find it", err)
	}
	return found[0].ID, nil
}

func (w *wsAPI) setUICert(ctx context.Context, id int) error {
	return w.call(ctx, "system.general.update", []any{map[string]int{"ui_certificate": id}}, nil)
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
	_, err := w.waitJob(ctx, jobID)
	return err
}

func (w *wsAPI) restartUI(ctx context.Context) error {
	return w.call(ctx, "system.general.ui_restart", nil, nil)
}
