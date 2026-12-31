package truenas

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"golang.org/x/net/websocket"
)

func TestImportSwitchRestart(t *testing.T) {
	var created map[string]string
	var general map[string]int
	var calls []string
	polls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer key" {
			w.WriteHeader(401)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v2.0/certificate":
			_ = json.NewDecoder(r.Body).Decode(&created)
			_, _ = w.Write([]byte(`42`))
		case "GET /api/v2.0/core/get_jobs":
			polls++
			if polls < 2 {
				_, _ = w.Write([]byte(`[{"id":42,"state":"RUNNING"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":42,"state":"SUCCESS"}]`))
		case "GET /api/v2.0/certificate":
			if r.URL.Query().Get("name") == created["name"] {
				_ = json.NewEncoder(w).Encode([]any{map[string]any{"id": 7, "name": created["name"]}})
				return
			}
			_, _ = w.Write([]byte(`[{"id":1,"name":"truenas_default"},{"id":5,"name":"certpush-20261201000000"},{"id":7,"name":"certpush-20270210031500"}]`))
		case "PUT /api/v2.0/system/general":
			_ = json.NewDecoder(r.Body).Decode(&general)
			_, _ = w.Write([]byte(`{}`))
		case "DELETE /api/v2.0/certificate/id/5":
			_, _ = w.Write([]byte(`99`))
		case "GET /api/v2.0/system/general/ui_restart":
			_, _ = w.Write([]byte(`null`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", Cleanup: true, Insecure: true, pollEvery: time.Millisecond,
		now: func() time.Time { return time.Date(2027, 2, 10, 3, 15, 0, 0, time.UTC) }, served: servedAtOnce})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C\n"), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	if created["create_type"] != "CERTIFICATE_CREATE_IMPORTED" || !strings.HasPrefix(created["name"], "certpush-20270210031500-") || created["privatekey"] != "K\n" {
		t.Fatalf("created %v", created)
	}
	if general["ui_certificate"] != 7 {
		t.Fatalf("general %v", general)
	}
	all := strings.Join(calls, "|")
	if !strings.HasPrefix(all, "POST /api/v2.0/certificate|") {
		t.Fatalf("auto mode should fall back to REST when /api/current is missing: %v", calls)
	}
	if !strings.Contains(all, "DELETE /api/v2.0/certificate/id/5") || strings.Contains(all, "/id/1") || strings.Index(all, "GET /api/v2.0/system/general/ui_restart") > strings.Index(all, "DELETE /api/v2.0/certificate/id/5") {
		t.Fatalf("calls %v", calls)
	}
}

func TestFailedJob(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2.0/certificate" {
			_, _ = w.Write([]byte(`3`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":3,"state":"FAILED","error":"fake: key and certificate differ"}]`))
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", Insecure: true, pollEvery: time.Millisecond})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")})
	if err == nil || !strings.Contains(err.Error(), "job 3 failed") || strings.Contains(err.Error(), "fake: key and certificate differ") {
		t.Fatalf("got %v", err)
	}
}

// fakeRPC follows the TrueNAS JSON-RPC 2.0 WebSocket API (api.truenas.com
// v25.04+ and acme.sh deploy/truenas_websocat.sh): auth.login_with_api_key
// returns true, certificate.create is a job (returns its id), core.get_jobs
// takes [[["id","=",N]]], system.general.update takes [{"ui_certificate":N}],
// certificate.delete is a job, system.general.ui_restart returns null. An
// unauthenticated call fails with an error object.
type fakeRPC struct {
	authed                      bool
	methods                     []string
	created                     map[string]any
	ui                          float64
	deleted                     []float64
	sawKey                      bool
	restartRefused, restartDrop bool
	// running makes every job stay RUNNING.
	running bool
	// jobRunning signals after the fixture has answered a real job poll.
	jobRunning     chan struct{}
	jobPollStarted chan struct{}
	jobPollHold    <-chan struct{}
	// slowDelete is the old object whose cleanup job never finishes.
	slowDelete                    float64
	badDeleteJob, badDeleteResult bool
	// extra is added to the certificate.query answer.
	extra []map[string]any
	// stale sends an answer with another id before each real answer.
	stale bool
	// open counts the connections still open, and conns all of them.
	open, conns atomic.Int32
}

func (f *fakeRPC) serve(ws *websocket.Conn) {
	f.open.Add(1)
	f.conns.Add(1)
	defer f.open.Add(-1)
	for {
		var req struct {
			JSONRPC string            `json:"jsonrpc"`
			ID      int               `json:"id"`
			Method  string            `json:"method"`
			Params  []json.RawMessage `json:"params"`
		}
		if err := websocket.JSON.Receive(ws, &req); err != nil {
			return
		}
		f.methods = append(f.methods, req.Method)
		reply := func(result any) {
			if f.stale {
				_ = websocket.JSON.Send(ws, map[string]any{"jsonrpc": "2.0", "id": req.ID + 1000, "result": "fake: stale"})
			}
			_ = websocket.JSON.Send(ws, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		}
		if req.JSONRPC != "2.0" {
			_ = websocket.JSON.Send(ws, map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32600, "message": "fake: bad request"}})
			continue
		}
		if req.Method == "auth.login_with_api_key" {
			var key string
			_ = json.Unmarshal(req.Params[0], &key)
			f.authed = key == "key"
			reply(f.authed)
			continue
		}
		if !f.authed {
			_ = websocket.JSON.Send(ws, map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32001, "message": "fake: call failed", "data": map[string]any{"reason": "fake: not signed in"}}})
			continue
		}
		// An unrelated event notification must be skipped by the client.
		_ = websocket.JSON.Send(ws, map[string]any{"jsonrpc": "2.0", "method": "collection_update", "params": map[string]any{}})
		switch req.Method {
		case "certificate.create":
			_ = json.Unmarshal(req.Params[0], &f.created)
			reply(42)
		case "core.get_jobs":
			if f.jobPollStarted != nil {
				select {
				case f.jobPollStarted <- struct{}{}:
				default:
				}
			}
			if f.jobPollHold != nil {
				<-f.jobPollHold
				return
			}
			var filter [][]any
			_ = json.Unmarshal(req.Params[0], &filter)
			id := filter[0][2].(float64)
			if f.running || (id == 199 && f.slowDelete != 0) {
				reply([]any{map[string]any{"id": id, "state": "RUNNING"}})
				if f.jobRunning != nil {
					select {
					case f.jobRunning <- struct{}{}:
					default:
					}
				}
			} else if id == 42 {
				reply([]any{map[string]any{"id": 42, "state": "SUCCESS", "result": map[string]any{"id": 7, "name": f.created["name"]}}})
			} else {
				result := !f.badDeleteResult
				reply([]any{map[string]any{"id": id, "state": "SUCCESS", "result": result}})
			}
		case "system.general.update":
			var p map[string]float64
			_ = json.Unmarshal(req.Params[0], &p)
			f.ui = p["ui_certificate"]
			reply(map[string]any{"ui_certificate": f.ui})
		case "certificate.query":
			var opts map[string]any
			if len(req.Params) > 1 {
				_ = json.Unmarshal(req.Params[1], &opts)
			}
			f.sawKey = opts["select"] == nil
			list := []any{map[string]any{"id": 1, "name": "truenas_default"}, map[string]any{"id": 5, "name": "certpush-20261201000000"}, map[string]any{"id": 7, "name": f.created["name"]}}
			for _, e := range f.extra {
				list = append(list, e)
			}
			reply(list)
		case "certificate.delete":
			var id float64
			_ = json.Unmarshal(req.Params[0], &id)
			f.deleted = append(f.deleted, id)
			if f.badDeleteJob {
				reply(nil)
			} else if f.slowDelete == id {
				reply(199)
			} else {
				reply(99)
			}
		case "system.general.ui_restart":
			if f.restartDrop {
				return
			}
			if f.restartRefused {
				_ = websocket.JSON.Send(ws, map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32602, "message": "fixture private restart reply"}})
				continue
			}
			reply(nil)
		default:
			_ = websocket.JSON.Send(ws, map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "fake: no such method"}})
		}
	}
}

func newRPCServer(t *testing.T, f *fakeRPC) *httptest.Server {
	mux := http.NewServeMux()
	mux.Handle("/api/current", websocket.Handler(f.serve))
	mux.HandleFunc("/api/v2.0/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("REST used although the WebSocket API exists: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(410)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestWebSocketImportSwitchRestart(t *testing.T) {
	f := &fakeRPC{}
	srv := newRPCServer(t, f)
	d, err := New(Config{BaseURL: srv.URL, APIKey: "key", Cleanup: true, Insecure: true, pollEvery: time.Millisecond,
		now: func() time.Time { return time.Date(2027, 2, 10, 3, 15, 0, 0, time.UTC) }, served: servedAtOnce})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C\n"), ChainPEM: []byte("I\n"), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	if f.created["create_type"] != "CERTIFICATE_CREATE_IMPORTED" || !strings.HasPrefix(f.created["name"].(string), "certpush-20270210031500-") ||
		f.created["certificate"] != "C\nI\n" || f.created["privatekey"] != "K\n" {
		t.Fatalf("created %v", f.created)
	}
	if f.ui != 7 {
		t.Fatalf("ui_certificate %v", f.ui)
	}
	if len(f.deleted) != 1 || f.deleted[0] != 5 || f.sawKey {
		t.Fatalf("deleted %v, query without select %v", f.deleted, f.sawKey)
	}
	if f.methods[0] != "auth.login_with_api_key" || !slices.Contains(f.methods, "system.general.ui_restart") ||
		slices.Index(f.methods, "system.general.ui_restart") > slices.Index(f.methods, "certificate.delete") {
		t.Fatalf("methods %v", f.methods)
	}
}

func TestWebSocketBadKey(t *testing.T) {
	srv := newRPCServer(t, &fakeRPC{})
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "wrong", Insecure: true})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")})
	if err == nil || !strings.Contains(err.Error(), "API key rejected") {
		t.Fatalf("got %v", err)
	}
}

func TestForcedWebSocketOnOldSystem(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", API: APIWebSocket, Insecure: true})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")})
	if err == nil || !strings.Contains(err.Error(), "before 25.04") {
		t.Fatalf("got %v", err)
	}
}

func TestRejectsPlainHTTP(t *testing.T) {
	if _, err := New(Config{BaseURL: "http://nas01.example.com", APIKey: "key"}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("got %v", err)
	}
	if _, err := New(Config{BaseURL: "https://nas01.example.com", APIKey: "key", API: "soap"}); err == nil {
		t.Fatal("expected error for unknown API")
	}
}

// A job that never ends must not hold up Install past JobTimeout.
func TestRESTJobTimeout(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2.0/certificate" {
			_, _ = w.Write([]byte(`3`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":3,"state":"RUNNING"}]`))
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", API: APIREST, JobTimeout: 20 * time.Millisecond, Insecure: true, pollEvery: time.Millisecond})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")})
	if err == nil || !strings.Contains(err.Error(), "job 3 not finished after 20ms") {
		t.Fatalf("got %v", err)
	}
}

func TestWebSocketJobTimeout(t *testing.T) {
	f := &fakeRPC{running: true}
	srv := newRPCServer(t, f)
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", JobTimeout: 20 * time.Millisecond, Insecure: true, pollEvery: time.Millisecond})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")})
	if err == nil || !strings.Contains(err.Error(), "job 42 not finished after 20ms") {
		t.Fatalf("got %v", err)
	}
	if f.ui != 0 {
		t.Fatal("switched the web UI although the import did not finish")
	}
}

func TestConfigFromEnvJobTimeout(t *testing.T) {
	t.Setenv("CERTPUSH_TRUENAS_URL", "https://nas01.example.com")
	t.Setenv("CERTPUSH_TRUENAS_API_KEY", "key")
	t.Setenv("CERTPUSH_TRUENAS_JOB_TIMEOUT", "")
	c, err := ConfigFromEnv()
	if err != nil || c.JobTimeout != 10*time.Minute {
		t.Fatalf("%+v %v", c, err)
	}
}

func wsDevice(t *testing.T, f *fakeRPC, cleanup bool) *Device {
	t.Helper()
	d, err := New(Config{BaseURL: newRPCServer(t, f).URL, APIKey: "key", Cleanup: cleanup, Insecure: true, pollEvery: time.Millisecond,
		now: func() time.Time { return time.Date(2027, 2, 10, 3, 15, 0, 0, time.UTC) }, served: servedAtOnce})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

var wsCert = certpush.Certificate{CertPEM: []byte("C\n"), KeyPEM: []byte("K\n")}

// Cleanup deletes only names made of the prefix and certpush's own time
// stamp, and only when asked.
func TestCleanupOnlyOwnNamesAndOnlyWhenAsked(t *testing.T) {
	f := &fakeRPC{extra: []map[string]any{
		{"id": 8, "name": "certpush-lab-20261201000000"}, {"id": 9, "name": "certpush-manual"},
		{"id": 10, "name": "certpush-2026120100000"}, {"id": 11, "name": "certpush-20261201000000-old"},
		{"id": 12, "name": "xcertpush-20261201000000"},
		{"id": 13, "name": "certpush-20270210031500-ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{"id": 14, "name": "certpush-20280210031500-ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	}}
	if err := wsDevice(t, f, true).Install(context.Background(), wsCert); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 1 || f.deleted[0] != 5 {
		t.Fatalf("deleted %v, want only 5", f.deleted)
	}
	f = &fakeRPC{}
	if err := wsDevice(t, f, false).Install(context.Background(), wsCert); err != nil {
		t.Fatal(err)
	}
	for _, m := range f.methods {
		if m == "certificate.query" || m == "certificate.delete" {
			t.Fatalf("cleanup ran without being asked: %v", f.methods)
		}
	}
}

// An answer with another id (a stale answer) is skipped, not taken for the
// answer to the call.
func TestWebSocketSkipsAnswersWithOtherID(t *testing.T) {
	f := &fakeRPC{stale: true}
	if err := wsDevice(t, f, false).Install(context.Background(), wsCert); err != nil {
		t.Fatal(err)
	}
	if f.ui != 7 {
		t.Fatalf("ui_certificate %v", f.ui)
	}
}

// A cancelled run ends the wait for a job at once, not at the next poll.
func TestWebSocketCancelEndsJobWait(t *testing.T) {
	f := &fakeRPC{running: true, jobRunning: make(chan struct{}, 1)}
	d := wsDevice(t, f, false)
	d.cfg.pollEvery = time.Hour
	d.cfg.JobTimeout = 2 * time.Hour
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Install(ctx, wsCert) }()
	select {
	case <-f.jobRunning:
	case err := <-done:
		t.Fatalf("install stopped before the first job poll: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the fixture did not observe an import job poll")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait for the job didn't end with the run")
	}
}

// The WebSocket connection checks the server's certificate unless Insecure
// is set.
func TestWebSocketChecksTLSUnlessInsecure(t *testing.T) {
	f := &fakeRPC{}
	srv := newRPCServer(t, f)
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", API: APIWebSocket})
	err := d.Install(context.Background(), wsCert)
	if err == nil || !strings.Contains(err.Error(), "certificate") || len(f.methods) != 0 {
		t.Fatalf("an unchecked certificate was accepted: %v, methods %v", err, f.methods)
	}
}

// servedAtOnce stands in for the check that the web UI serves the new
// certificate after its restart.
func servedAtOnce(context.Context, []byte) error { return nil }

// The older certificates are removed only after the restart, once the web
// UI serves the new one; when it doesn't in time, they stay.
func TestCleanupWaitsForTheServedCertificate(t *testing.T) {
	for name, served := range map[string]func(context.Context, []byte) error{
		"served":     servedAtOnce,
		"not served": func(context.Context, []byte) error { return errors.New("fake: old certificate still served") },
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRPC{}
			d, err := New(Config{BaseURL: newRPCServer(t, f).URL, APIKey: "key", Cleanup: true, Insecure: true, pollEvery: time.Millisecond,
				now: func() time.Time { return time.Date(2027, 2, 10, 3, 15, 0, 0, time.UTC) }, served: served})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), wsCert)
			if name == "served" && err != nil || name == "not served" && !errors.Is(err, certpush.ErrInstallCleanupIncomplete) {
				t.Fatal(err)
			}
			restart, del := -1, -1
			for i, m := range f.methods {
				switch m {
				case "system.general.ui_restart":
					restart = i
				case "certificate.delete":
					if del < 0 {
						del = i
					}
				}
			}
			if name == "served" && (restart < 0 || del < restart) {
				t.Fatalf("delete before the restart: %v", f.methods)
			}
			if name == "not served" && del >= 0 {
				t.Fatalf("deleted while the new certificate wasn't served: %v", f.methods)
			}
		})
	}
}

// The cleanup's second connection is closed too, like the first.
func TestEveryConnectionIsClosed(t *testing.T) {
	f := &fakeRPC{}
	if err := wsDevice(t, f, true).Install(context.Background(), wsCert); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := f.open.Load(); n != 0 || f.conns.Load() != 2 {
		t.Fatalf("%d of %d connections still open", n, f.conns.Load())
	}
}

// A failed second connection, made only to clean up, ends the install
// with a typed cleanup-incomplete result: the certificate is in place,
// and no additional deletion is safe.
func TestCleanupReconnectFailureReportsIncomplete(t *testing.T) {
	f := &fakeRPC{}
	d := wsDevice(t, f, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.cfg.served = func(context.Context, []byte) error {
		cancel() // the second connect then fails
		return nil
	}
	if err := d.Install(ctx, wsCert); !errors.Is(err, certpush.ErrInstallCleanupIncomplete) {
		t.Fatal(err)
	}
	if len(f.deleted) != 0 {
		t.Fatalf("deleted %v without a second connection", f.deleted)
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := f.open.Load(); n != 0 {
		t.Fatalf("%d connections still open", n)
	}
}

func TestCleanupKeepsSameSecondAndNewerNames(t *testing.T) {
	f := &fakeRPC{extra: []map[string]any{
		{"id": 8, "name": "certpush-20270210031500-ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{"id": 9, "name": "certpush-20270210031501-ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{"id": 10, "name": "certpush-20270210031459-ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	}}
	d, e := New(Config{BaseURL: newRPCServer(t, f).URL, APIKey: "key", Cleanup: true, Insecure: true, pollEvery: time.Millisecond, now: func() time.Time { return time.Date(2027, 2, 10, 3, 15, 0, 0, time.UTC) }, served: servedAtOnce})
	if e != nil {
		t.Fatal(e)
	}
	if e = d.Install(t.Context(), wsCert); e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(f.deleted, []float64{5, 10}) {
		t.Fatalf("pruned same-second or newer name: %v", f.deleted)
	}
}

func TestCleanupRequiresPositiveDeleteJobAndResult(t *testing.T) {
	for _, invalidJob := range []bool{true, false} {
		f := &fakeRPC{badDeleteJob: invalidJob, badDeleteResult: !invalidJob, extra: []map[string]any{{"id": 8, "name": "certpush-20261202000000"}}}
		d := wsDevice(t, f, true)
		e := d.Install(t.Context(), wsCert)
		if !errors.Is(e, certpush.ErrInstallCleanupIncomplete) || !slices.Equal(f.deleted, []float64{5}) {
			t.Fatalf("uncertain cleanup continued: %v, deletes=%v", e, f.deleted)
		}
		if invalidJob {
			last := slices.Index(f.methods, "certificate.delete")
			if last < 0 || last != len(f.methods)-1 {
				t.Fatalf("invalid job should not be polled: %v", f.methods)
			}
		}
	}
}
