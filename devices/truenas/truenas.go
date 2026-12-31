// Package truenas imports a certificate into TrueNAS (SCALE / Community
// Edition and CORE) and makes it the web UI certificate.
//
// TrueNAS won't replace a certificate in place, so each run imports a new
// one named <prefix>-<timestamp>-<nonce>, switches the web UI to it and restarts the
// UI.
//
// Two APIs are used. TrueNAS 25.04 and later have the JSON-RPC 2.0 WebSocket
// API at wss://<host>/api/current; the REST API (/api/v2.0) was deprecated in
// 25.04 and is removed in TrueNAS 26. Older releases only have REST. By
// default the WebSocket API is tried first and REST is used when the server
// has no /api/current endpoint.
//
// TrueNAS requires HTTPS for API key authentication and revokes a user API key
// sent over plain HTTP, so only https:// URLs are accepted.
package truenas

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// API choices for Config.API.
const (
	APIAuto      = "auto"
	APIWebSocket = "websocket"
	APIREST      = "rest"
)

// Config holds the settings for one TrueNAS system.
type Config struct {
	// BaseURL is the web UI address, for example https://nas01.example.com.
	BaseURL string
	// APIKey is created under the user menu > API Keys.
	APIKey string
	// NamePrefix names imported certificates. Default "certpush".
	NamePrefix string
	// Cleanup deletes older certificates certpush imported (the prefix, a
	// dash, its time stamp and optional old/new attempt identifier), once the web UI has restarted and serves
	// the new one. When that isn't seen in time they stay, for a later run.
	Cleanup bool
	// API is "auto" (default: WebSocket, REST when the system has no
	// WebSocket JSON-RPC API), "websocket" or "rest".
	API string
	// JobTimeout bounds the wait for each TrueNAS job (the import, a
	// cleanup delete). Default 10 minutes.
	JobTimeout time.Duration
	Insecure   bool
	HTTPClient *http.Client
	now        func() time.Time
	pollEvery  time.Duration
	// served waits for the web UI to serve leaf; tests stand in for
	// certpush.Verify.
	served func(ctx context.Context, leaf []byte) error
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_TRUENAS_URL (https only)", "CERTPUSH_TRUENAS_API_KEY",
	"CERTPUSH_TRUENAS_NAME_PREFIX (optional, default certpush)", "CERTPUSH_TRUENAS_CLEANUP (optional)",
	"CERTPUSH_TRUENAS_API (optional: auto, websocket or rest; default auto)",
	"CERTPUSH_TRUENAS_JOB_TIMEOUT (optional, default 10m)", "CERTPUSH_TRUENAS_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_TRUENAS_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("truenas", "TRUENAS")
	c := Config{
		BaseURL:    r.Str("URL", true),
		APIKey:     r.Str("API_KEY", true),
		NamePrefix: r.Default("NAME_PREFIX", "certpush"),
		Cleanup:    r.Bool("CLEANUP", false),
		API:        r.Default("API", APIAuto),
		JobTimeout: r.Duration("JOB_TIMEOUT", defaultJobTimeout),
		Insecure:   r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

const defaultJobTimeout = 10 * time.Minute

// Device is a TrueNAS system.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a TrueNAS device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("truenas", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("truenas: use an https:// URL: TrueNAS revokes an API key that is sent over plain HTTP")
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	if len(cfg.NamePrefix) > 78 {
		return nil, fmt.Errorf("truenas: name prefix must fit in 78 bytes to leave room for the unique import identifier")
	}
	switch cfg.API {
	case "":
		cfg.API = APIAuto
	case APIAuto, APIWebSocket, APIREST:
	default:
		return nil, fmt.Errorf("truenas: API must be auto, websocket or rest, not %q", cfg.API)
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.served == nil {
		cfg.served = func(ctx context.Context, leaf []byte) error {
			return certpush.Verify(ctx, httpx.HostPort(u, "443"), u.Hostname(), leaf)
		}
	}
	if cfg.pollEvery == 0 {
		cfg.pollEvery = 2 * time.Second
	}
	if cfg.JobTimeout <= 0 {
		cfg.JobTimeout = defaultJobTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	} else {
		// A caller's own client gets the same rule on redirects.
		client = httpx.SameHostRedirects(client)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "truenas" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

type certEntry struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// importedCertID refuses to guess a binding from an incomplete or
// ambiguous lookup response, even when the query was filtered by name.
func importedCertID(name string, found []certEntry) (int, error) {
	if len(found) != 1 || found[0].Name != name || found[0].ID <= 0 {
		return 0, devmsg.Own("imported but could not find it: lookup must return exactly one certificate with the requested name and a positive ID")
	}
	return found[0].ID, nil
}

// backend is one of the two TrueNAS APIs.
type backend interface {
	importCert(ctx context.Context, name string, fullchain, key []byte) (int, error)
	setUICert(ctx context.Context, id int) error
	listCerts(ctx context.Context) ([]certEntry, error)
	deleteCert(ctx context.Context, id int) error
	restartUI(ctx context.Context) error
	close()
}

func (d *Device) connect(ctx context.Context) (backend, error) {
	if d.cfg.API == APIREST {
		return &restAPI{d}, nil
	}
	ws, err := d.dialWS(ctx)
	if err == nil {
		return ws, nil
	}
	if d.cfg.API == APIAuto && errors.Is(err, errNoWebSocketAPI) {
		return &restAPI{d}, nil
	}
	return nil, err
}

// Install imports the certificate, makes it the web UI certificate and
// restarts the web UI.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("truenas: a private key is required")
	}
	b, err := d.connect(ctx)
	if err != nil {
		return fmt.Errorf("truenas: %w", err)
	}
	defer b.close()
	return d.install(ctx, b, cert)
}

func (d *Device) install(ctx context.Context, b backend, cert certpush.Certificate) error {
	name := d.cfg.NamePrefix + "-" + strings.ReplaceAll(httpx.Stamp(d.cfg.now()), "-", "")
	// Same-second installs cannot share an import or recovery name.
	name += "-" + rand.Text()
	id, err := b.importCert(ctx, name, cert.FullChain(), cert.KeyPEM)
	if err != nil {
		return devmsg.Upload("truenas: import "+name, err)
	}
	// TrueNAS doesn't apply a new ui_certificate on its own; the ui_restart
	// below does.
	if err := b.setUICert(ctx, id); err != nil {
		return fmt.Errorf("truenas: set web UI certificate: %w", err)
	}
	// A definite refusal is not success. A connection interrupted by
	// the restart is different: check the exact leaf without retrying.
	confirmed := false
	if restartErr := b.restartUI(ctx); restartErr != nil {
		var status *httpx.StatusError
		var refusal *rpcError
		if errors.As(restartErr, &status) {
			if errors.Is(restartErr, certpush.ErrOutcomeUnknown) {
				return restartErr
			}
			switch status.Code {
			case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
				problem := fmt.Errorf("%w: %w", devmsg.Upload("truenas: restart web UI", restartErr), certpush.ErrOutcomeUnknown)
				if parentErr := ctx.Err(); parentErr != nil {
					return errors.Join(problem, parentErr)
				}
				return problem
			default:
				return devmsg.Upload("truenas: restart web UI", restartErr)
			}
		}
		if errors.As(restartErr, &refusal) && !errors.Is(restartErr, certpush.ErrOutcomeUnknown) {
			return devmsg.Upload("truenas: restart web UI", restartRefusal{refusal})
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(restartErr, err)
		}
		if !httpx.ConnectionDropped(restartErr) {
			return devmsg.Upload("truenas: restart web UI", restartErr)
		}
		wctx, cancel := context.WithTimeout(ctx, restartWait)
		err := d.cfg.served(wctx, cert.CertPEM)
		cancel()
		// A verification helper can return success at its deadline if
		// the checks completed so far matched. An expired parent still
		// takes precedence; the local verification deadline does not.
		if parentErr := ctx.Err(); err != nil || parentErr != nil {
			problem := fmt.Errorf("%w: %w", devmsg.Upload("truenas: restart reply interrupted; check which certificate is served", restartErr), certpush.ErrOutcomeUnknown)
			if parentErr != nil {
				return errors.Join(problem, parentErr)
			}
			return problem
		}
		confirmed = true
	}
	if !d.cfg.Cleanup {
		return nil
	}
	// Preserve older certificates until the UI serves the new one.
	if !confirmed {
		wctx, cancel := context.WithTimeout(ctx, restartWait)
		err = d.cfg.served(wctx, cert.CertPEM)
		cancel()
		if err != nil {
			return devmsg.CleanupIncomplete("truenas: requested cleanup skipped because served certificate was not confirmed", safeWSCause(err))
		}
	}
	// The first connection likely went with the restart: clean up over a
	// second one, closed too. If it can't be made, a later run cleans up.
	b2, err := d.connect(ctx)
	if err != nil {
		return devmsg.CleanupIncomplete("truenas: could not start requested cleanup", safeWSCause(err))
	}
	defer b2.close()
	all, err := b2.listCerts(ctx)
	if err != nil {
		return devmsg.CleanupIncomplete("truenas: certificate cleanup inventory not confirmed", safeWSCause(err))
	}
	for _, c := range all {
		if c.ID == id || !d.olderName(c.Name, name) {
			continue
		}
		if ctx.Err() != nil {
			return devmsg.CleanupIncomplete("truenas: cleanup interrupted", ctx.Err())
		}
		err := b2.deleteCert(ctx, c.ID)
		if err == nil {
			continue
		}
		var denied interface{ DeviceRefused() }
		// Known refusal (including in-use certificate) is safe to
		// skip. Unknown deletion is not proof of remote quiescence.
		if !errors.Is(err, certpush.ErrOutcomeUnknown) && errors.As(err, &denied) {
			continue
		}
		return devmsg.CleanupIncomplete("truenas: cleanup delete not confirmed", safeWSCause(err))
	}
	return nil
}

// ownName reports whether name is one certpush gave an import: the prefix,
// a dash and the time stamp of Install (14 digits), with a 26-character
// per-attempt nonce on new names, so neither a certificate
// named "<prefix>-something" nor one of a longer prefix such as
// "<prefix>-lab" matches.
func (d *Device) ownName(name string) bool {
	rest, ok := strings.CutPrefix(name, d.cfg.NamePrefix+"-")
	if !ok {
		return false
	}
	if len(rest) == 41 && rest[14] == '-' {
		for _, r := range rest[15:] {
			if !((r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7')) {
				return false
			}
		}
		rest = rest[:14]
	}
	if len(rest) != 14 {
		return false
	}
	for _, r := range rest {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Do not prune an object from a concurrent same-second or newer attempt.
func (d *Device) olderName(candidate, current string) bool {
	if !d.ownName(candidate) || !d.ownName(current) {
		return false
	}
	c := strings.TrimPrefix(candidate, d.cfg.NamePrefix+"-")
	n := strings.TrimPrefix(current, d.cfg.NamePrefix+"-")
	return c[:14] < n[:14]
}

// restAPI is the REST API v2.0 (TrueNAS 25.10 and earlier).
type restAPI struct{ d *Device }

func (r *restAPI) close() {}

func (r *restAPI) waitJob(ctx context.Context, id int) error {
	job, cancel := context.WithTimeout(ctx, r.d.cfg.JobTimeout)
	defer cancel()
	state := ""
	for {
		var jobs []jobReceipt
		err := r.call(job, http.MethodGet, fmt.Sprintf("/core/get_jobs?id=%d", id), nil, &jobs)
		var replyState, replyError string
		if err == nil && len(jobs) == 1 && jobs[0].ID == id {
			replyState, replyError = jobs[0].State, jobs[0].Error
		}
		if err == nil && (len(jobs) > 1 || (len(jobs) == 1 && jobs[0].ID != id)) {
			return errors.Join(malformedJobReceipt(id), ctx.Err())
		}
		if replyState == "SUCCESS" && replyError != "" {
			return errors.Join(malformedJobReceipt(id), ctx.Err())
		}
		if stop := jobPollResult(ctx, job, id, state, r.d.cfg.JobTimeout, replyState, "", err); stop != nil {
			return stop
		}
		state = replyState
		if state == "SUCCESS" {
			return nil
		}
		select {
		case <-job.Done():
			return jobPollContextError(ctx, job, id, state, r.d.cfg.JobTimeout)
		case <-time.After(r.d.cfg.pollEvery):
		}
	}
}

func (r *restAPI) importCert(ctx context.Context, name string, fullchain, key []byte) (int, error) {
	var job json.RawMessage
	err := r.call(ctx, http.MethodPost, "/certificate", map[string]any{
		"create_type": "CERTIFICATE_CREATE_IMPORTED",
		"name":        name,
		"certificate": string(fullchain),
		"privatekey":  string(key),
	}, &job)
	if err != nil {
		return 0, err
	}
	var jobID int
	if json.Unmarshal(job, &jobID) != nil || jobID <= 0 {
		return 0, wsUnknown(ctx, "REST certificate create returned no positive job ID", nil)
	}
	if err := r.waitJob(ctx, jobID); err != nil {
		if definitiveJobRefusal(err) {
			return 0, err
		}
		step := "truenas: REST certificate create job not confirmed"
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			step = fmt.Sprintf("truenas: job %d not finished after %s", jobID, r.d.cfg.JobTimeout)
		}
		return 0, devmsg.OutcomeUnknown(step, safeWSCause(err))
	}
	var found []certEntry
	if err := r.call(ctx, http.MethodGet, "/certificate?name="+url.QueryEscape(name), nil, &found); err != nil {
		return 0, devmsg.OutcomeUnknown("truenas: imported but could not find it", safeWSCause(err))
	}
	id, e := importedCertID(name, found)
	if e != nil {
		return 0, devmsg.OutcomeUnknown("truenas: imported but could not find it", nil)
	}
	return id, nil
}

func (r *restAPI) setUICert(ctx context.Context, id int) error {
	var raw json.RawMessage
	if e := r.call(ctx, http.MethodPut, "/system/general", map[string]int{"ui_certificate": id}, &raw); e != nil {
		return e
	}
	// Legacy REST implementations acknowledge a completed update with an
	// empty body or empty object. If they return settings, require the
	// exact requested certificate instead of accepting an arbitrary body.
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("{}")) || confirmedUIResult(raw, id) {
		return nil
	}
	return wsUnknown(ctx, "REST UI binding response did not confirm the requested certificate", nil)
}

func (r *restAPI) listCerts(ctx context.Context) ([]certEntry, error) {
	var all []certEntry
	err := r.call(ctx, http.MethodGet, "/certificate", nil, &all)
	return all, err
}

func (r *restAPI) deleteCert(ctx context.Context, id int) error {
	return r.call(ctx, http.MethodDelete, fmt.Sprintf("/certificate/id/%d", id), nil, nil)
}

// restartRefusal marks a matched JSON-RPC restart refusal so renewal does
// not replace it with context cancellation after TrueNAS answered.
type restartRefusal struct{ *rpcError }

func (e restartRefusal) Unwrap() error { return e.rpcError }
func (restartRefusal) DeviceRefused()  {}

func (r *restAPI) restartUI(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.d.base.String()+"/api/v2.0/system/general/ui_restart", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.d.cfg.APIKey)
	req.Header.Set("Accept", "application/json")
	// This endpoint changes state despite using GET. Do not let the
	// standard transport replay it on a reused connection, or redirect
	// it. Preserve caller-supplied custom transports as configured.
	client := *r.d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	var connected atomic.Bool
	_, standardTransport := transport.(*http.Transport)
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}))
	if standard, ok := transport.(*http.Transport); ok {
		own := standard.Clone()
		own.DisableKeepAlives = true
		defer own.CloseIdleConnections()
		client.Transport = own
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	resp, err := client.Do(req)
	if err != nil {
		if !standardTransport || connected.Load() {
			return wsUnknown(ctx, "REST restart reply interrupted", err)
		}
		return errors.Join(safeWSCause(err), ctx.Err())
	}
	defer resp.Body.Close()
	// An explicit refusal must have a complete noncontradictory receipt,
	// just as the other REST writes do.
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode < 400 || resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429 {
			return wsUnknown(ctx, "REST restart status not confirmed", status)
		}
		raw, e := io.ReadAll(io.LimitReader(resp.Body, wsReplyLimit+1))
		trim := bytes.TrimSpace(raw)
		media := strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]))
		if e != nil || len(raw) > wsReplyLimit || (resp.ContentLength > 0 && int64(len(raw)) != resp.ContentLength) || ((media == "application/json" || strings.HasSuffix(media, "+json") || (len(trim) > 0 && (trim[0] == '{' || trim[0] == '['))) && (!uniqueRPCJSON(trim) || jsonPositiveRefusal(trim))) {
			return wsUnknown(ctx, "REST restart refusal receipt not confirmed", errors.Join(status, e))
		}
		return restMutationRefusal{status}
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, wsReplyLimit+1))
	if e != nil {
		return wsUnknown(ctx, "REST restart reply incomplete", e)
	}
	trim := bytes.TrimSpace(raw)
	if len(raw) > wsReplyLimit || (resp.ContentLength > 0 && int64(len(raw)) != resp.ContentLength) || (len(trim) > 0 && !bytes.Equal(trim, []byte("null"))) {
		return wsUnknown(ctx, "REST restart receipt not confirmed", nil)
	}
	return nil
}

// jobPollRefusal marks a definitive job failure without exposing device text
// when a caller needs a safe report of the error.
type jobPollRefusal struct{ error }

func (e jobPollRefusal) Unwrap() error     { return e.error }
func (e jobPollRefusal) Error() string     { return e.SafeError() }
func (e jobPollRefusal) SafeError() string { return devmsg.Safe(e.error) }
func (jobPollRefusal) DeviceRefused()      {}

// jobPollResult gives a definitive reply already received priority over a
// deadline. Incomplete responses and gateway errors are not definite replies.
func jobPollResult(parent, job context.Context, id int, state string, timeout time.Duration, replyState, replyError string, pollErr error) error {
	if pollErr == nil && (replyState == "FAILED" || replyState == "ABORTED") {
		return jobPollRefusal{devmsg.Said(fmt.Sprintf("job %d %s", id, strings.ToLower(replyState)), replyError)}
	}
	var rpc *rpcError
	if errors.As(pollErr, &rpc) {
		return jobPollRefusal{pollErr}
	}
	var status *httpx.StatusError
	if errors.As(pollErr, &status) {
		switch status.Code {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		default:
			return pollErr
		}
	}
	if stop := jobPollContextError(parent, job, id, state, timeout); stop != nil {
		return stop
	}
	return pollErr
}

// jobPollContextError preserves earlier caller cancellation and labels an
// exhausted per-job budget, including time spent in a blocked request.
func jobPollContextError(parent, job context.Context, id int, state string, timeout time.Duration) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if err := job.Err(); err != nil {
		return fmt.Errorf("%w: %w", jobTimeoutErr(id, state, timeout), err)
	}
	return nil
}

// jobTimeoutErr reports a job that has not ended within the timeout, with
// the last state TrueNAS gave ("" when it did not list the job).
func jobTimeoutErr(id int, state string, timeout time.Duration) error {
	if state == "" {
		state = "not listed"
	}
	return devmsg.Said(fmt.Sprintf("job %d not finished after %s", id, timeout), "state "+state)
}

// restartWait bounds the wait for the web UI to serve the new certificate
// before older ones are removed.
const restartWait = 2 * time.Minute
