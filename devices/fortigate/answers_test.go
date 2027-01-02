package fortigate

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

// shortWriter takes the first n writes, and half of the next one.
type shortWriter struct{ n int }

func (w *shortWriter) Write(b []byte) (int, error) {
	if w.n--; w.n >= 0 {
		return len(b), nil
	}
	if len(b) < 2 {
		return 0, io.ErrClosedPipe
	}
	return len(b) / 2, nil
}

// talk is a CLI at the given mode whose answers are all written out.
func talk(mode, answers string) *fortiCLI {
	return &fortiCLI{r: bufio.NewReader(strings.NewReader(answers)), w: io.Discard, host: "FGT1", mode: mode}
}

// A refusal counts only when it is complete and the CLI is where it was:
// anything else may have changed something.
func TestWhichRefusalsAreDefinite(t *testing.T) {
	const refused = "Command fail. Return code -7\r\n"
	for name, c := range map[string]struct {
		mode, answer string
		definite     bool
	}{
		"refused":                     {"local", refused + "FGT1 (local) # ", true},
		"two codes":                   {"local", refused + refused + "FGT1 (local) # ", false},
		"no code":                     {"local", "Command fail.\r\nFGT1 (local) # ", false},
		"a code that is no number":    {"local", "Return code -99999999999999999999\r\nFGT1 (local) # ", false},
		"refused, but somewhere else": {"local", refused + "FGT1 # ", false},
		"another host":                {"local", refused + "FGT2 (local) # ", false},
		"cut off":                     {"local", refused, false},
		"an endless answer":           {"local", strings.Repeat("x", 4<<20), false},
	} {
		t.Run(name, func(t *testing.T) {
			err := talk(c.mode, c.answer).do(t.Context(), "set x", "fixture step", c.mode)
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) == c.definite {
				t.Fatalf("definite should be %t: %v", c.definite, err)
			}
			var code interface{ VendorCode() string }
			if c.definite && (!errors.As(err, &code) || code.VendorCode() != "-7") {
				t.Errorf("the return code is lost: %v", err)
			}
		})
	}
	// A statement that was never sent changed nothing.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := talk("", "").do(ctx, "end", "fixture step", ""); !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Errorf("cancelled before: %v", err)
	}
}

// A connection that takes only half of what certpush types.
func TestHalfWrittenInput(t *testing.T) {
	for name, c := range map[string]struct {
		writes int
		answer string
	}{
		"the statement":      {0, ""},
		"the password":       {1, adminPasswordPrompt},
		"the key at --More-": {1, "line\r\n" + morePrompt},
	} {
		t.Run(name, func(t *testing.T) {
			f := talk("global", c.answer)
			f.w, f.password = &shortWriter{n: c.writes}, "fixture-secret"
			err := f.do(t.Context(), "end", "fixture step", "")
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), "fixture-secret") {
				t.Errorf("got %v", err)
			}
		})
	}
	var facts interface{ Timeout() bool }
	if err := safeCause(io.ErrShortWrite); !errors.Is(err, io.ErrShortWrite) || errors.As(err, &facts) {
		t.Errorf("a short write became %v", err)
	}
}

// After a refusal certpush leaves the entry. Whether that worked has to be
// seen too.
func TestLeavingARefusedEdit(t *testing.T) {
	refusal := cliRefusal{step: "fixture", code: -7}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, c := range map[string]struct {
		ctx      context.Context
		answers  string
		definite bool
	}{
		"left at the top":                {t.Context(), "FGT1 # ", true},
		"left at the table":              {t.Context(), "FGT1 (local) # FGT1 # ", true},
		"cancelled before":               {cancelled, "", false},
		"abort isn't confirmed":          {t.Context(), "", false},
		"leaving the table is cut off":   {t.Context(), "FGT1 (local) # ", false},
		"leaving the table is not taken": {t.Context(), "FGT1 (local) # FGT1 (local) # ", false},
	} {
		t.Run(name, func(t *testing.T) {
			err := talk("entry", c.answers).abortRefusedEdit(c.ctx, refusal, "entry", "local")
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) == c.definite {
				t.Errorf("definite should be %t: %v", c.definite, err)
			}
			var said cliRefusal
			if c.definite && (!errors.As(err, &said) || said != refusal) {
				t.Errorf("the refusal is lost: %v", err)
			}
		})
	}
}

func TestKnownCAWhoseEditStaysOpen(t *testing.T) {
	ca, _ := testcert.SelfSigned("ca.example.test")
	d, err := New(Config{BaseURL: "https://192.0.2.1", Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	const inTable, known = "FGT1 (ca) # ", "Return code -328\r\n"
	entry := "FGT1 (certpush~) # "
	for name, c := range map[string]struct {
		answers string
		ok      bool
	}{
		"back at the table":      {inTable + entry + entry + known + inTable + "FGT1 # ", true},
		"abort isn't confirmed":  {inTable + entry + entry + known + entry, false},
		"abort goes to the top":  {inTable + entry + entry + known + entry + "FGT1 # ", true},
		"refused for the others": {inTable + entry + entry + "Return code -7\r\n" + entry + inTable + "FGT1 # ", false},
		"end isn't confirmed":    {inTable + entry + entry + inTable, false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := d.importCAsSSH(t.Context(), talk("", c.answers), ca); (err == nil) != c.ok {
				t.Errorf("imported should be %t: %v", c.ok, err)
			}
		})
	}
	other := append([]byte("-----BEGIN X-----\n-----END X-----\n"), ca...)
	if err := d.importCAsSSH(t.Context(), talk("", ""), other[:len("-----BEGIN X-----\n-----END X-----\n")]); err != nil {
		t.Errorf("a block that is no certificate: %v", err)
	}
}

// An answer that says two things, or something certpush doesn't know, is no
// receipt.
func TestWhichObjectsAreReceipts(t *testing.T) {
	for body, want := range map[string]bool{
		`{"status":"success"}`:                  true,
		` {"a":[1,{"b":null}],"c":{"d":true}} `: true,
		``:                                      false,
		`[]`:                                    false,
		`{"status":"success"`:                   false,
		`{"status":"error","status":"success"}`: false,
		`{"status":"error","STATUS":"success"}`: false,
		`{"a":{"b":1,"b":2}}`:                   false,
		`{"a":[{"b":1,"b":2}]}`:                 false,
		`{"a":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `}`: false,
	} {
		if got := uniqueFortiObject([]byte(body)); got != want {
			t.Errorf("%.60s: %t, want %t", body, got, want)
		}
	}
	for body, want := range map[string]bool{
		`{}`:                                     true,
		`{"status":"success","http_status":200}`: true,
		`{"status":"error","http_status":500,"error":-7}`: true,
		`{"Status":"success"}`:                            false,
		`{"status":5}`:                                    false,
		`{"status":""}`:                                   false,
		`{"status":"success","http_status":500}`:          false,
		`{"status":"error","http_status":200}`:            false,
		`{"http_status":"200"}`:                           false,
		`{"http_status":null}`:                            false,
		`{"status":"success","error":-7}`:                 false,
		`{"status":"error","error":0}`:                    false,
		`{"status":"error","error":"-7"}`:                 false,
		`{"status":"error","error":null}`:                 false,
	} {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &raw); err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, valid := decodeFortiStatus(raw); valid != want {
			t.Errorf("%s: %t, want %t", body, valid, want)
		}
	}
}

// What is left of an error says what kind it was, and nothing else.
func TestCausesKeepTheirKind(t *testing.T) {
	const private = "private-host.example.test"
	timeout := func(err error) bool {
		var n net.Error
		return errors.As(err, &n) && n.Timeout()
	}
	for name, c := range map[string]struct {
		err  error
		kept func(error) bool
	}{
		"timeout": {&net.DNSError{Err: private, IsTimeout: true}, timeout},
		"network": {&net.DNSError{Err: private}, func(err error) bool {
			var n net.Error
			return errors.As(err, &n) && !n.Timeout()
		}},
		"deadline of a connection": {os.ErrDeadlineExceeded, timeout},
		"dial":                     {&net.OpError{Op: "dial", Err: errors.New(private)}, preDispatch},
		"a code, cleaned twice": {safeCause(cliRefusal{code: -7}), func(err error) bool {
			var code interface{ VendorCode() string }
			var refused interface{ DeviceRefused() }
			return errors.As(err, &code) && code.VendorCode() == "-7" && !errors.As(err, &refused)
		}},
		"anything else": {errors.New(private), func(err error) bool { return err != nil }},
	} {
		t.Run(name, func(t *testing.T) {
			err := safeCause(c.err)
			if !c.kept(err) || strings.Contains(err.Error(), private) {
				t.Errorf("became %v", err)
			}
		})
	}
	refusal := fortiRefusal{cause: &httpx.StatusError{Code: http.StatusForbidden}}
	if refusal.VendorCode() != "" || !strings.Contains(refusal.Error(), "403") {
		t.Errorf("a refusal without a code: %q, %v", refusal.VendorCode(), refusal)
	}
	refusal.hasCode, refusal.code = true, -7
	if refusal.VendorCode() != "-7" || !strings.Contains(refusal.Error(), "-7") {
		t.Errorf("a refusal with a code: %q, %v", refusal.VendorCode(), refusal)
	}
}

func TestCleanupAnswers(t *testing.T) {
	const current, old = "certpush-20270101-000002", "certpush-20270101-000001"
	for name, c := range map[string]struct {
		keep, list string
		delete     int
		calls      int
		ok         bool
	}{
		"deleted":                   {current, `{"status":"success","results":[{"name":"` + old + `"}]}`, 200, 2, true},
		"still in use":              {current, `{"status":"success","results":[{"name":"` + old + `"}]}`, 403, 2, true},
		"delete fails":              {current, `{"status":"success","results":[{"name":"` + old + `"}]}`, 503, 2, false},
		"no list":                   {current, `{"status":"success"}`, 200, 1, false},
		"a name that isn't its own": {"web", ``, 200, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			d, err := New(Config{BaseURL: "https://fortigate.example.test", Token: "t", settle: 300 * time.Millisecond,
				HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.Method == http.MethodDelete {
						return faultReply(r, c.delete, map[int]string{200: `{"status":"success"}`, 403: `{"status":"error"}`}[c.delete]), nil
					}
					return faultReply(r, 200, c.list), nil
				})}})
			if err != nil {
				t.Fatal(err)
			}
			err = d.cleanup(t.Context(), c.keep)
			if (err == nil) != c.ok || calls != c.calls {
				t.Errorf("after %d calls: %v", calls, err)
			}
			if err != nil && !errors.Is(err, certpush.ErrInstallCleanupIncomplete) {
				t.Errorf("the new certificate is in use, so only the clean-up failed: %v", err)
			}
		})
	}
}

// Cleaning up after an install over SSH goes through the REST API.
func TestCleanupAfterSSH(t *testing.T) {
	d, _ := startFakeForti(t, &fakeFortiCLI{})
	listed := 0
	d.cfg.Cleanup, d.cfg.Token = true, "t"
	d.client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		listed++
		return faultReply(r, 200, `{"status":"success","results":[]}`), nil
	})}
	if err := d.Install(t.Context(), chainCert(t)); err != nil || listed != 1 {
		t.Errorf("%d lists: %v", listed, err)
	}
}

// Without a session, a terminal or a shell nothing was typed, so nothing has
// changed.
func TestNoCLIAfterTheLogin(t *testing.T) {
	for _, refuse := range []string{"session", "pty-req", "shell"} {
		srv := sshxtest.Start(t)
		srv.Refuse = func(kind string) bool { return kind == refuse }
		d, err := New(Config{BaseURL: "https://fw01.example.test", SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Install(t.Context(), chainCert(t)); err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
			t.Errorf("%s refused: %v", refuse, err)
		}
	}
}

func TestChangedHostKey(t *testing.T) {
	srv := sshxtest.Start(t)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(other)
	if err != nil {
		t.Fatal(err)
	}
	known := t.TempDir() + "/known_hosts"
	if err := os.WriteFile(known, []byte(knownhosts.Line([]string{srv.Addr}, key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{BaseURL: "https://fw01.example.test", SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", KnownHosts: known}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(t.Context(), chainCert(t)); err == nil || !strings.Contains(err.Error(), "host key has changed") {
		t.Errorf("got %v", err)
	}
}

func TestSettings(t *testing.T) {
	good := Config{BaseURL: "https://192.0.2.1", Token: "t", HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		t.Errorf("%s %s was sent", r.Method, r.URL.Path)
		return nil, errors.New("no requests here")
	})}}
	d, err := New(good)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "fortigate" {
		t.Errorf("named %q", d.Name())
	}
	for name, c := range map[string]Config{
		"no address":               {Token: "t"},
		"no token and no SSH":      {BaseURL: good.BaseURL},
		"SSH without a login":      {BaseURL: good.BaseURL, SSH: sshx.Config{User: "admin"}},
		"clean-up without a token": {BaseURL: good.BaseURL, Cleanup: true, SSH: sshx.Config{User: "admin", Password: "pw"}},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	d.cfg.NamePrefix = strings.Repeat("x", 21) // longer than New takes
	if err := d.Install(t.Context(), chainCert(t)); err == nil || !strings.Contains(err.Error(), "shorten the prefix") {
		t.Errorf("a name that is too long: %v", err)
	}
	d, _ = startFakeForti(t, &fakeFortiCLI{})
	bad := chainCert(t)
	bad.KeyPEM = []byte(`a "quote"`)
	if err := d.Install(t.Context(), bad); err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Errorf("a key that is no PEM: %v", err)
	}
}

// The setting was typed and taken, so a refusal of the last statement, or of
// the second of two settings, leaves the outcome open.
func TestSSHRefusalAfterASettingWasTaken(t *testing.T) {
	for at, sslVPN := range map[string]bool{"global:end -": false, "settings:end -": true, "global:set admin-server-cert": true} {
		t.Run(at, func(t *testing.T) {
			d, _ := startFakeForti(t, &fakeFortiCLI{refuseAt: at})
			d.cfg.SSLVPN = sslVPN
			if err := d.Install(t.Context(), chainCert(t)); !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Errorf("got %v", err)
			}
		})
	}
	// VPN is first even when both are requested; when it is the only
	// binding, a definite refusal likewise leaves it unchanged.
	d, _ := startFakeForti(t, &fakeFortiCLI{refuseAt: "settings:set servercert"})
	d.cfg.SSLVPN, d.cfg.AdminGUI = true, false
	if err := d.Install(t.Context(), chainCert(t)); err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Errorf("the only setting refused: %v", err)
	}
}

func TestSSHStoredCertificateCantBeListed(t *testing.T) {
	cert := chainCert(t)
	d, f := startFakeForti(t, &fakeFortiCLI{refuseAt: ":show full-configuration", local: map[string]map[string]string{"here": {"certificate": strings.TrimSpace(string(cert.CertPEM))}}})
	err := d.Install(t.Context(), cert)
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "couldn't be listed") {
		t.Errorf("got %v", err)
	}
	if f.adminCert != "" {
		t.Error("the admin interface was switched")
	}
}

func TestSSHAskedForAPasswordItDoesntHave(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	file := t.TempDir() + "/key"
	if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeFortiCLI{askPassword: "pw", local: map[string]map[string]string{}, ca: map[string]string{}}
	srv := sshxtest.Start(t)
	srv.AnyKey, srv.Shell = true, f.serve
	d, err := New(Config{BaseURL: "https://fw01.example.test", AdminGUI: true, SSH: sshx.Config{Host: srv.Addr, User: "admin", KeyFile: file, InsecureHostKey: true}})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(t.Context(), chainCert(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "CERTPUSH_FORTIGATE_SSH_PASSWORD") || f.adminCert != "" {
		t.Errorf("got %v", err)
	}
}

func TestSSHNoPrompt(t *testing.T) {
	for name, first := range map[string]string{"nothing": "", "inside a table": "FGT01 (local) # "} {
		t.Run(name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			srv.Shell = func(rw io.ReadWriter) { _, _ = io.WriteString(rw, first) }
			d, err := New(Config{BaseURL: "https://fw01.example.test", SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), chainCert(t)); err == nil || !strings.Contains(err.Error(), "no top-level FortiOS CLI prompt") {
				t.Errorf("got %v", err)
			}
		})
	}
}
