package omv

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

type fakeOMV struct {
	certs     map[string]map[string]string // uuid -> object
	gui       webGUI
	calls     []string
	applied   bool
	applies   int
	loggedOut bool
	twoFactor bool
	dirty     bool
	// dirtyAnswer, when set, is the raw JSON answer to Config.isDirty in
	// place of dirty; "-" leaves the response out.
	dirtyAnswer string
	// dropApply cuts the connection of the first Config.applyChanges after
	// applying it, as nginx's restart can.
	dropApply       bool
	applyReply      string
	applyStatus     int
	afterFirstApply func(*fakeOMV)
}

func fake(t *testing.T, f *fakeOMV) *httptest.Server {
	if f.certs == nil {
		f.certs = map[string]map[string]string{}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rpc.php" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(415)
			return
		}
		var req struct {
			Service, Method string
			Params          json.RawMessage
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &req)
		call := req.Service + "." + req.Method
		f.calls = append(f.calls, call)
		fail := func(code int, msg string) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"response": nil, "error": map[string]any{"code": 0, "message": msg}})
		}
		ok := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"response": v, "error": nil}) }
		if call != "Session.login" {
			if c, err := r.Cookie("X-OPENMEDIAVAULT-SESSIONID"); err != nil || c.Value != "s1" {
				fail(401, "fake: not signed in")
				return
			}
		}
		switch call {
		case "Session.login":
			var p map[string]string
			_ = json.Unmarshal(req.Params, &p)
			if p["username"] != "admin" || p["password"] != "openmediavault" {
				fail(400, "fake: login refused")
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "X-OPENMEDIAVAULT-SESSIONID", Value: "s1", Path: "/"})
			if f.twoFactor {
				ok(map[string]any{"username": "admin", "status": "challengeRequired"})
				return
			}
			ok(map[string]any{"authenticated": true, "username": "admin"})
		case "Session.logout":
			f.loggedOut = true
			ok(nil)
		case "WebGui.getSettings":
			ok(f.gui)
		case "WebGui.setSettings":
			var g map[string]any
			_ = json.Unmarshal(req.Params, &g)
			for _, k := range []string{"port", "enablessl", "sslport", "forcesslonly", "sslcertificateref", "timeout"} {
				if _, there := g[k]; !there {
					fail(400, "missing "+k)
					return
				}
			}
			_ = json.Unmarshal(req.Params, &f.gui)
			ok(f.gui)
		case "CertificateMgmt.getList":
			var data []map[string]string
			for u, o := range f.certs {
				data = append(data, map[string]string{"uuid": u, "comment": o["comment"]})
			}
			ok(map[string]any{"total": len(data), "data": data})
		case "CertificateMgmt.set":
			var p map[string]string
			_ = json.Unmarshal(req.Params, &p)
			if !strings.Contains(p["privatekey"], "PRIVATE KEY") || !strings.Contains(p["certificate"], "CERTIFICATE") {
				fail(500, "fake: certificate refused")
				return
			}
			u := p["uuid"]
			if u == newUUID {
				u = "11111111-2222-4333-8444-555555555555"
			} else if _, there := f.certs[u]; !there {
				fail(500, "fake: no such object")
				return
			}
			f.certs[u] = p
			ok(map[string]string{"uuid": u, "comment": p["comment"], "certificate": p["certificate"]})
		case "CertificateMgmt.delete":
			var p map[string]string
			_ = json.Unmarshal(req.Params, &p)
			if p["uuid"] == f.gui.SSLCertificateRef {
				fail(500, "fake: certificate in use")
				return
			}
			if _, there := f.certs[p["uuid"]]; !there {
				fail(500, "fake: no such object")
				return
			}
			delete(f.certs, p["uuid"])
			ok(nil)
		case "Config.isDirty":
			// openmediavault 7 and later check the parameters against an
			// object schema, so null is refused.
			if p := strings.TrimSpace(string(req.Params)); !strings.HasPrefix(p, "{") {
				fail(500, "fake: params is not an object")
				return
			}
			switch f.dirtyAnswer {
			case "":
				ok(f.dirty)
			case "-":
				_, _ = io.WriteString(w, `{"error":null}`)
			default:
				_, _ = io.WriteString(w, `{"response":`+f.dirtyAnswer+`,"error":null}`)
			}
		case "Config.applyChanges":
			f.applied = true
			f.applies++
			if f.applies == 1 && f.afterFirstApply != nil {
				f.afterFirstApply(f)
			}
			if f.dropApply && f.applies == 1 {
				if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = conn.Close()
				}
				return
			}
			if f.applyReply != "" {
				if f.applyStatus != 0 {
					if f.applyStatus == 307 {
						w.Header().Set("Location", "/rpc.php")
					}
					w.WriteHeader(f.applyStatus)
				}
				_, _ = io.WriteString(w, f.applyReply)
				return
			}
			ok([]string{"certificates", "nginx"})
		default:
			fail(400, "unknown method "+call)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func cert() certpush.Certificate {
	leaf, key := testcert.SelfSigned("nas.example.com")
	return certpush.Certificate{CertPEM: leaf, ChainPEM: []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), KeyPEM: key}
}

func device(t *testing.T, srv *httptest.Server) *Device {
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "openmediavault"})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFirstInstallAddsCertAndTurnsOnHTTPS(t *testing.T) {
	f := &fakeOMV{gui: webGUI{Port: 80, SSLPort: 443, Timeout: 5, SSLCertificateRef: ""}}
	d := device(t, fake(t, f))
	c := cert()
	if err := d.Install(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	u := "11111111-2222-4333-8444-555555555555"
	if f.certs[u]["certificate"] != string(c.FullChain()) || f.certs[u]["comment"] != "certpush" {
		t.Fatalf("certs = %v", f.certs)
	}
	if !f.gui.EnableSSL || f.gui.SSLCertificateRef != u || f.gui.Port != 80 || f.gui.Timeout != 5 {
		t.Fatalf("web interface settings = %+v", f.gui)
	}
	if !f.applied || !f.loggedOut {
		t.Fatalf("applied %v, logged out %v", f.applied, f.loggedOut)
	}
	if d.Address() != net.JoinHostPort(d.base.Hostname(), "443") {
		t.Fatalf("address %s", d.Address())
	}
}

func TestRenewalAddsNewCertAndRemovesOld(t *testing.T) {
	old := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	other := "99999999-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	f := &fakeOMV{
		certs: map[string]map[string]string{old: {"comment": "certpush"}, other: {"comment": "other"}},
		gui:   webGUI{Port: 80, EnableSSL: true, SSLPort: 8443, SSLCertificateRef: old, Timeout: 5},
	}
	d := device(t, fake(t, f))
	if err := d.Install(context.Background(), cert()); err != nil {
		t.Fatal(err)
	}
	u := "11111111-2222-4333-8444-555555555555"
	if f.gui.SSLCertificateRef != u || f.gui.SSLPort != 8443 {
		t.Fatalf("the web interface must switch to the new certificate: %+v", f.gui)
	}
	if _, there := f.certs[old]; there {
		t.Fatal("the old certpush certificate must be removed")
	}
	if _, there := f.certs[other]; !there {
		t.Fatal("certificates without the certpush comment must stay")
	}
	if f.applies != 2 {
		t.Fatalf("applies = %d, want 2 (switch, then clean-up)", f.applies)
	}
	if d.Address() != d.base.Hostname()+":8443" {
		t.Fatalf("address %s", d.Address())
	}
}

func TestErrors(t *testing.T) {
	srv := fake(t, &fakeOMV{})
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "wrong"})
	if err := d.Install(context.Background(), cert()); err == nil || !strings.Contains(err.Error(), "fake: login refused") {
		t.Fatalf("got %v", err)
	}
	d = device(t, fake(t, &fakeOMV{twoFactor: true}))
	if err := d.Install(context.Background(), cert()); err == nil || !strings.Contains(err.Error(), "second factor") {
		t.Fatalf("got %v", err)
	}
	if _, err := New(Config{BaseURL: srv.URL, Username: "admin"}); err == nil {
		t.Fatal("want an error without a password")
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("x")}); err == nil {
		t.Fatal("want an error without a key")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_OMV_URL", "http://nas")
	t.Setenv("CERTPUSH_OMV_USERNAME", "admin")
	t.Setenv("CERTPUSH_OMV_PASSWORD", "pw")
	c, err := ConfigFromEnv()
	if err != nil || c.Comment != "certpush" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestRefusedUploadKeepsStatusNotMessage(t *testing.T) {
	d := device(t, fake(t, &fakeOMV{}))
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"), KeyPEM: []byte("not a key")})
	var se *httpx.StatusError
	if err == nil || !strings.Contains(err.Error(), "CertificateMgmt.set: HTTP 500 (RPC code 0)") ||
		strings.Contains(err.Error(), "fake: certificate refused") || !errors.As(err, &se) || se.Code != 500 {
		t.Fatalf("got %v", err)
	}
}

// Changes waiting to be applied stop the run before anything changes,
// unless ApplyPending is set.
func TestPendingChangesStop(t *testing.T) {
	f := &fakeOMV{dirty: true, gui: webGUI{Port: 80, SSLPort: 443}}
	d := device(t, fake(t, f))
	err := d.Install(context.Background(), cert())
	if err == nil || !strings.Contains(err.Error(), "CERTPUSH_OMV_APPLY_PENDING=true") {
		t.Fatalf("got %v", err)
	}
	for _, c := range f.calls {
		if c == "CertificateMgmt.set" || c == "WebGui.setSettings" || c == "Config.applyChanges" {
			t.Fatalf("changed something with changes pending: %v", f.calls)
		}
	}
	d.cfg.ApplyPending = true
	if err := d.Install(context.Background(), cert()); err != nil || !f.applied {
		t.Fatalf("with ApplyPending: %v, applied %v", err, f.applied)
	}
	t.Setenv("CERTPUSH_OMV_URL", "https://nas.example.com")
	t.Setenv("CERTPUSH_OMV_USERNAME", "admin")
	t.Setenv("CERTPUSH_OMV_PASSWORD", "pw")
	t.Setenv("CERTPUSH_OMV_APPLY_PENDING", "true")
	if c, err := ConfigFromEnv(); err != nil || !c.ApplyPending {
		t.Fatalf("%+v %v", c, err)
	}
}

// An error inside an HTTP 200 answer is an error, and from the upload it
// comes without openmediavault's words.
func TestErrorInsideOKAnswer(t *testing.T) {
	for _, method := range []string{"CertificateMgmt.set", "WebGui.setSettings"} {
		f := &fakeOMV{gui: webGUI{Port: 80, SSLPort: 443}}
		inner := fake(t, f)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), `"`+strings.Split(method, ".")[1]+`"`) && strings.Contains(string(b), `"`+strings.Split(method, ".")[0]+`"`) {
				_ = json.NewEncoder(w).Encode(map[string]any{"response": nil, "error": map[string]any{"code": 0, "message": "fake: device words 6e0d"}})
				return
			}
			r.Body = io.NopCloser(strings.NewReader(string(b)))
			inner.Config.Handler.ServeHTTP(w, r)
		}))
		d := device(t, srv)
		err := d.Install(context.Background(), cert())
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), method) {
			t.Fatalf("%s: got %v", method, err)
		}
		if method == "CertificateMgmt.set" && strings.Contains(err.Error(), "6e0d") {
			t.Fatalf("upload error shows the device's words: %v", err)
		}
		if f.applied {
			t.Fatalf("%s: applied after an error", method)
		}
	}
}

// Config.isDirty is sent {} (null is refused by openmediavault 7+, and by
// the fake), and only an answer of false lets the install go on without
// the opt-in.
func TestIsDirtyAnswers(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		pending      bool
		goesOn       bool
		want         string
	}{
		{"false", "false", false, true, ""},
		{"true", "true", false, false, "changes are waiting to be applied"},
		{"missing", "-", false, false, "didn't answer true or false"},
		{"null", "null", false, false, "didn't answer true or false"},
		{"string", `"false"`, false, false, "didn't answer true or false"},
		{"number", "0", false, false, "didn't answer true or false"},
		{"object", "{}", false, false, "didn't answer true or false"},
		{"null with opt-in", "null", true, true, ""},
		{"true with opt-in", "true", true, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeOMV{dirtyAnswer: tc.answer, gui: webGUI{Port: 80, SSLPort: 443}}
			d := device(t, fake(t, f))
			d.cfg.ApplyPending = tc.pending
			err := d.Install(context.Background(), cert())
			if tc.goesOn {
				if err != nil || !f.applied {
					t.Fatalf("got %v, applied %v", err, f.applied)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "CERTPUSH_OMV_APPLY_PENDING=true") {
				t.Fatalf("got %v", err)
			}
			for _, c := range f.calls {
				if c == "CertificateMgmt.set" || c == "WebGui.setSettings" || c == "Config.applyChanges" {
					t.Fatalf("changed something: %v", f.calls)
				}
			}
		})
	}
}

// The fake refuses null parameters for Config.isDirty, as openmediavault
// 7+ does, and the request certpush sends carries {}.
func TestIsDirtyParamsAreAnObject(t *testing.T) {
	var params []string
	f := &fakeOMV{gui: webGUI{Port: 80, SSLPort: 443}}
	inner := fake(t, f)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Method string
			Params json.RawMessage
		}
		_ = json.Unmarshal(b, &req)
		if req.Method == "isDirty" {
			params = append(params, string(req.Params))
		}
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		inner.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	d := device(t, srv)
	if err := d.Install(context.Background(), cert()); err != nil {
		t.Fatal(err)
	}
	if len(params) != 1 || params[0] != "{}" {
		t.Fatalf("isDirty params: %q", params)
	}

	// The fake itself refuses null, so a client that sent it would stop.
	s := &session{d: d, client: d.client}
	jar, _ := cookiejar.New(nil)
	c := *d.client
	c.Jar = jar
	s.client = &c
	if err := s.call(context.Background(), "Session", "login", map[string]string{"username": "admin", "password": "openmediavault"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.call(context.Background(), "Config", "isDirty", nil, nil); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("null params: %v", err)
	}
}

// When the apply's answer is lost, the earlier certificates stay: the drop
// doesn't show the apply finished, so a later run removes them.
func TestLostApplyAnswerKeepsEarlierCertificates(t *testing.T) {
	old := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	f := &fakeOMV{
		certs:     map[string]map[string]string{old: {"comment": "certpush"}},
		gui:       webGUI{Port: 80, EnableSSL: true, SSLPort: 443, SSLCertificateRef: old, Timeout: 5},
		dropApply: true,
	}
	d := device(t, fake(t, f))
	d.settle = 100 * time.Millisecond
	if err := d.Install(context.Background(), cert()); !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	if _, there := f.certs[old]; !there || f.applies != 1 {
		t.Fatalf("earlier certificate removed after a lost apply answer: certs %v, applies %d", f.certs, f.applies)
	}
	// The next run's apply is answered, and it removes both earlier ones.
	f.dropApply = false
	if err := d.Install(context.Background(), cert()); err != nil {
		t.Fatal(err)
	}
	if _, there := f.certs[old]; there {
		t.Fatal("the next run kept the earlier certificate")
	}
}

// The address keeps an IPv6 address in brackets.
func TestAddressIPv6(t *testing.T) {
	d, err := New(Config{BaseURL: "https://[fd00::2]", Username: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Address(); got != "[fd00::2]:443" {
		t.Fatalf("address %s", got)
	}
}

// A lost apply reply permits pruning only after OMV serves the exact leaf,
// still names its UUID in the web settings and has no other changes queued.
func TestLostApplyReplyChecksBeforePruning(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wrongLeaf  bool
		first      bool
		viaAddr    bool
		afterApply func(*fakeOMV)
		prune      bool
	}{
		{name: "confirmed", prune: true},
		{name: "confirmed first install", first: true},
		{name: "confirmed at the HTTPS address", viaAddr: true, prune: true},
		{name: "first install at the HTTPS address", viaAddr: true, first: true},
		{name: "wrong leaf", wrongLeaf: true},
		{name: "wrong leaf at the HTTPS address", viaAddr: true, wrongLeaf: true},
		{name: "settings changed", afterApply: func(f *fakeOMV) { f.gui.SSLCertificateRef = "another-object" }},
		{name: "pending change", afterApply: func(f *fakeOMV) { f.dirty = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf, key := testcert.SelfSigned("nas.example.test")
			want := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
			if tc.wrongLeaf {
				leaf, key = testcert.SelfSigned("other.example.test")
			}
			pair, err := tls.X509KeyPair(leaf, key)
			if err != nil {
				t.Fatal(err)
			}
			listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			listener.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
			listener.StartTLS()
			defer listener.Close()
			port := listener.Listener.Addr().(*net.TCPAddr).Port

			const old = "old-managed"
			const foreign = "operator-managed"
			f := &fakeOMV{
				certs:           map[string]map[string]string{old: {"comment": "certpush"}, foreign: {"comment": "manual"}},
				gui:             webGUI{Port: 80, EnableSSL: true, SSLPort: port, SSLCertificateRef: old, Timeout: 5},
				dropApply:       true,
				afterFirstApply: tc.afterApply,
			}
			if tc.first {
				delete(f.certs, old)
				f.gui.SSLCertificateRef = ""
			}
			d := device(t, fake(t, f))
			d.settle = 240 * time.Millisecond
			if tc.viaAddr {
				// Behind a port forward, the reported port answers nothing
				// and the configured HTTPS address is where OMV is served.
				f.gui.SSLPort = 1
				d.cfg.HTTPSAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			}
			if err := d.Install(t.Context(), want); (err == nil) != (tc.prune || tc.first) || (!(tc.prune || tc.first) && !errors.Is(err, certpush.ErrOutcomeUnknown)) {
				t.Fatal(err)
			}
			_, kept := f.certs[old]
			_, foreignKept := f.certs[foreign]
			_, newKept := f.certs[f.gui.SSLCertificateRef]
			expectedApplies := 1
			if tc.prune {
				expectedApplies++
			}
			if kept != (!tc.prune && !tc.first) || !foreignKept || (tc.prune && !newKept) || f.applies != expectedApplies {
				t.Fatalf("old kept=%v, foreign kept=%v, selected kept=%v, applies=%d", kept, foreignKept, newKept, f.applies)
			}
		})
	}
}

func TestFirstInstallUnconfirmedApply(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		status      int
		drop        bool
	}{
		{name: "connection dropped", drop: true},
		{name: "missing RPC acknowledgment", reply: `{}`},
		{name: "invalid RPC reply", reply: `fixture invalid reply`},
		{name: "gateway reply", reply: "fixture gateway error", status: 503},
		{name: "server reply", reply: "fixture server error", status: 500},
		{name: "redirect", reply: "fixture redirect", status: 307},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeOMV{gui: webGUI{Port: 80, SSLPort: 443}, dropApply: tc.drop, applyReply: tc.reply, applyStatus: tc.status}
			d := device(t, fake(t, f))
			d.settle = time.Millisecond
			err := d.Install(t.Context(), cert())
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != (tc.status != 307) || f.applies != 1 {
				t.Fatalf("expected one unconfirmed apply, got %v, attempts %d", err, f.applies)
			}
		})
	}
}
