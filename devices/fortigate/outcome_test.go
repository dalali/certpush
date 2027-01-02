package fortigate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

const privateFortiFixture = "fixture-private-response"

func assertSafeFortiTree(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), privateFortiFixture) || strings.Contains(devmsg.Safe(err), privateFortiFixture) {
		t.Fatal("raw diagnostic in returned error")
	}
	var status *httpx.StatusError
	var u *url.Error
	if errors.As(err, &u) || (errors.As(err, &status) && status.Body != "") {
		t.Fatal("raw status body or URL escaped")
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertSafeFortiTree(t, child)
		}
	case interface{ Unwrap() error }:
		assertSafeFortiTree(t, e.Unwrap())
	}
}
func faultReply(r *http.Request, code int, body string) *http.Response {
	h := make(http.Header)
	if code == 307 {
		h.Set("Location", r.URL.String())
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

func TestFortiGateRESTMutationReceipts(t *testing.T) {
	const local = "/api/v2/monitor/vpn-certificate/local/import"
	const ca = "/api/v2/monitor/vpn-certificate/ca/import"
	const vpn = "/api/v2/cmdb/vpn.ssl/settings"
	const gui = "/api/v2/cmdb/system/global"
	leaf, key := testcert.SelfSigned("fw.example.test")
	issuer, _ := testcert.SelfSigned("fixture issuer")
	for _, path := range []string{local, ca, vpn, gui} {
		for _, tc := range []struct {
			name    string
			code    int
			body    string
			unknown bool
		}{
			{"empty", 200, "", true},
			{"absent status", 200, "{}", true},
			{"null", 200, "null", true},
			{"duplicate status", 200, `{"status":"error","Status":"success"}`, true},
			{"malformed", 200, "{" + privateFortiFixture, true},
			{"contradictory", 200, `{"status":"success","http_status":500}`, true},
			{"success with device error", 200, `{"status":"success","error":-328}`, true},
			{"failure with zero error", 200, `{"status":"error","error":0}`, true},
			{"noncanonical status", 200, `{"Status":"success"}`, true},
			{"server failure", 500, privateFortiFixture, true},
			{"request timeout", 408, privateFortiFixture, true},
			{"redirect", 307, privateFortiFixture, true},
			{"explicit refusal", 200, `{"status":"error","http_status":500,"error":-61,"detail":"` + privateFortiFixture + `"}`, false},
			{"bare refusal", 403, privateFortiFixture, false},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				var calls []string
				client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					calls = append(calls, r.URL.Path)
					if r.GetBody != nil {
						t.Error("mutation retains request replay material")
					}
					if r.URL.Path == path {
						return faultReply(r, tc.code, tc.body), nil
					}
					return faultReply(r, 200, `{"status":"success"}`), nil
				})}
				d, err := New(Config{BaseURL: "https://fixture.example.test", Token: "fixture", AdminGUI: true, SSLVPN: true, Cleanup: true, HTTPClient: client})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: issuer, KeyPEM: key})
				// An acknowledged SSL VPN publication followed by any GUI
				// failure is a partial requested outcome.
				wantUnknown := tc.unknown || path == gui
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != wantUnknown || errors.Is(err, certpush.ErrInstallCleanupIncomplete) {
					t.Fatalf("wrong outcome: %v", err)
				}
				want := []string{local, ca, vpn, gui}
				want = want[:slicesIndex(want, path)+1]
				if !sameCalls(calls, want) {
					t.Fatalf("unexpected mutation order: %v", calls)
				}
				assertSafeFortiTree(t, err)
			})
		}
	}
}

func slicesIndex(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}
func sameCalls(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFortiGateAmbiguousCleanupStopsWithoutSecondDelete(t *testing.T) {
	const list = "/api/v2/cmdb/vpn.certificate/local"
	var deletes int
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == list {
			return faultReply(r, 200, `{"results":[{"name":"certpush-20260101-000000"},{"name":"certpush-20260102-000000"}]}`), nil
		}
		if r.Method == http.MethodDelete {
			deletes++
			return nil, io.ErrUnexpectedEOF
		}
		return faultReply(r, 200, `{"status":"success"}`), nil
	})}
	d, err := New(Config{BaseURL: "https://fixture.example.test", Token: "fixture", Cleanup: true, AdminGUI: true, HTTPClient: client, now: func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("fw.example.test")
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(err, certpush.ErrInstallCleanupIncomplete) || errors.Is(err, certpush.ErrOutcomeUnknown) || deletes != 1 {
		t.Fatalf("cleanup outcome or no-replay guard lost: %v", err)
	}
}

func TestFortiGateSSHUnknownStopsAtBoundary(t *testing.T) {
	for _, tc := range []struct{ label, kind string }{
		{"top:config vpn certificate local", "wrong mode"},
		{"local:edit", "drop after"},
		{"local:set private-key", "drop before"},
		{"local:set certificate", "drop after"},
		{"local:next", "wrong mode"},
		{"local:end", "drop after"},
		{"ca:next", "drop after"},
		{"global:set admin-server-cert", "wrong host"},
		{"global:end", "drop after"},
		{"settings:set servercert", "cancel"},
		{"settings:end", "drop after"},
	} {
		t.Run(tc.label+"/"+tc.kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d, f := startFakeForti(t, &fakeFortiCLI{faultLabel: tc.label, faultKind: tc.kind, cancel: cancel})
			d.cfg.SSLVPN = true
			err := d.Install(ctx, chainCert(t))
			var refused interface{ DeviceRefused() }
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refused) || errors.Is(err, certpush.ErrInstallCleanupIncomplete) {
				t.Fatalf("unconfirmed CLI mutation misclassified: %v", err)
			}
			if tc.kind == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("caller cancellation lost")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.trace) == 0 || f.trace[len(f.trace)-1] != tc.label {
				t.Fatalf("command followed unresolved mutation: %v", f.trace)
			}
			assertSafeFortiTree(t, err)
		})
	}
}
func TestFortiGateSSHUnconfirmedAbortDoesNotSendEnd(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{refuseCert: true, faultLabel: "local:abort", faultKind: "drop after"})
	err := d.Install(t.Context(), chainCert(t))
	var refused interface{ DeviceRefused() }
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refused) {
		t.Fatalf("unconfirmed recovery reported as definite refusal: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.trace) == 0 || f.trace[len(f.trace)-1] != "local:abort" {
		t.Fatalf("command followed unresolved abort: %v", f.trace)
	}
}

func TestFortiGateDuplicateCARequiresCompatibleReceipt(t *testing.T) {
	for _, tc := range []struct{ status, embedded int }{
		{401, 500}, {403, 500}, {429, 500}, {307, 500}, {200, 401}, {500, 403},
	} {
		t.Run(strconv.Itoa(tc.status)+"/"+strconv.Itoa(tc.embedded), func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					return faultReply(r, 200, `{"status":"success"}`), nil
				}
				if !strings.Contains(r.URL.Path, "/ca/import") {
					t.Fatal("mutation after incompatible duplicate CA receipt")
				}
				return faultReply(r, tc.status, `{"status":"error","error":-328,"http_status":`+strconv.Itoa(tc.embedded)+`}`), nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", Token: "fixture", AdminGUI: true, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("fw.example.test")
			ca, _ := testcert.SelfSigned("fixture issuer")
			if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key, ChainPEM: ca}); err == nil || calls != 2 {
				t.Fatalf("incompatible duplicate receipt was accepted: %v", err)
			}
		})
	}
}

func TestFortiGateFailedOrNoncanonicalCleanupStatusCannotAuthorizeDelete(t *testing.T) {
	for _, raw := range []string{
		`{"Status":"error","results":[{"name":"certpush-20260101-000000"}]}`,
		`{"error":-61,"results":[{"name":"certpush-20260101-000000"}]}`,
		`{"http_status":500,"results":[{"name":"certpush-20260101-000000"}]}`,
	} {
		t.Run(raw, func(t *testing.T) {
			deletes := 0
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					return faultReply(r, 200, raw), nil
				}
				if r.Method == http.MethodDelete {
					deletes++
				}
				return faultReply(r, 200, `{"status":"success"}`), nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", Token: "fixture", AdminGUI: true, Cleanup: true, HTTPClient: client, now: func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("fw.example.test")
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, certpush.ErrInstallCleanupIncomplete) || errors.Is(err, certpush.ErrOutcomeUnknown) || deletes != 0 {
				t.Fatalf("invalid cleanup receipt authorized deletion: %v", err)
			}
		})
	}
}

// The same requested bindings use the same order over SSH as over REST.
// Once the first binding is acknowledged, failure of the second is partial,
// rather than a definite refusal of the entire requested publication.
func TestFortiGateSSHBindingOrderAndOutcome(t *testing.T) {
	vpn := []string{"top:config vpn ssl settings", "settings:set servercert", "settings:end"}
	gui := []string{"top:config system global", "global:set admin-server-cert", "global:end"}
	both := append(append([]string{}, vpn...), gui...)
	for _, tc := range []struct {
		name                     string
		admin, ssl               bool
		refuseAt, noRight        string
		faultLabel, faultKind    string
		want                     []string
		unknown, refused, cancel bool
	}{
		{name: "both", admin: true, ssl: true, want: both},
		{name: "admin only", admin: true, want: gui},
		{name: "VPN only", ssl: true, want: vpn},
		{name: "first config refused", admin: true, ssl: true, noRight: "vpn ssl settings", want: both[:1], refused: true},
		{name: "first setting refused", admin: true, ssl: true, refuseAt: "settings:set servercert", want: both[:2], refused: true},
		{name: "first end refused", admin: true, ssl: true, refuseAt: "settings:end -", want: both[:3], unknown: true},
		{name: "first end unconfirmed", admin: true, ssl: true, faultLabel: "settings:end", faultKind: "drop after", want: both[:3], unknown: true},
		{name: "second config refused", admin: true, ssl: true, noRight: "system global", want: both[:4], unknown: true},
		{name: "second setting refused", admin: true, ssl: true, refuseAt: "global:set admin-server-cert", want: both[:5], unknown: true},
		{name: "second end refused", admin: true, ssl: true, refuseAt: "global:end -", want: both[:6], unknown: true},
		{name: "second end unconfirmed", admin: true, ssl: true, faultLabel: "global:end", faultKind: "drop after", want: both[:6], unknown: true},
		{name: "second canceled", admin: true, ssl: true, faultLabel: "top:config system global", faultKind: "cancel", want: both[:4], unknown: true, cancel: true},
		{name: "admin only refused", admin: true, refuseAt: "global:set admin-server-cert", want: gui[:2], refused: true},
		{name: "VPN only refused", ssl: true, refuseAt: "settings:set servercert", want: vpn[:2], refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d, f := startFakeForti(t, &fakeFortiCLI{refuseAt: tc.refuseAt, noRight: tc.noRight, faultLabel: tc.faultLabel, faultKind: tc.faultKind, cancel: cancel})
			d.cfg.AdminGUI, d.cfg.SSLVPN = tc.admin, tc.ssl
			d.cfg.Cleanup, d.cfg.Token = true, "fixture"
			cleanupCalls := 0
			d.client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				cleanupCalls++
				return faultReply(r, 200, `{"results":[]}`), nil
			})}
			err := d.Install(ctx, chainCert(t))
			var refused interface{ DeviceRefused() }
			if (err != nil) != (tc.unknown || tc.refused) || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.As(err, &refused) != tc.refused || errors.Is(err, certpush.ErrInstallCleanupIncomplete) || errors.Is(err, context.Canceled) != tc.cancel {
				t.Fatalf("wrong binding disposition: %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			var bindings []string
			for _, cmd := range f.trace {
				if cmd == vpn[0] || cmd == gui[0] || strings.HasPrefix(cmd, "settings:") || strings.HasPrefix(cmd, "global:") {
					bindings = append(bindings, cmd)
				}
			}
			if !sameCalls(bindings, tc.want) {
				t.Fatalf("wrong binding order: %v", bindings)
			}
			if err != nil {
				if cleanupCalls != 0 || f.trace[len(f.trace)-1] != tc.want[len(tc.want)-1] {
					t.Fatalf("commands or cleanup followed a failed binding: %v, cleanup %d", f.trace, cleanupCalls)
				}
				assertSafeFortiTree(t, err)
			} else if cleanupCalls != 1 || (f.sslCert != "") != tc.ssl || (f.adminCert != "") != tc.admin || tc.ssl && tc.admin && f.sslCert != f.adminCert {
				t.Fatalf("requested publication not completed")
			}
		})
	}
}

func TestFortiGateSSHCleanupListFailureAfterPublication(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{})
	d.cfg.SSLVPN, d.cfg.Cleanup, d.cfg.Token = true, true, "fixture"
	var calls []string
	d.client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		return faultReply(r, 403, privateFortiFixture), nil
	})}
	err := d.Install(t.Context(), chainCert(t))
	if !errors.Is(err, certpush.ErrInstallCleanupIncomplete) || errors.Is(err, certpush.ErrOutcomeUnknown) || !sameCalls(calls, []string{"GET /api/v2/cmdb/vpn.certificate/local"}) {
		t.Fatalf("cleanup failure lost its disposition or replayed publication: %v, %v", err, calls)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sslCert == "" || f.sslCert != f.adminCert {
		t.Fatal("both bindings must have been acknowledged before cleanup")
	}
	for _, cmd := range []string{"settings:set servercert", "global:set admin-server-cert"} {
		count := 0
		for _, got := range f.trace {
			if got == cmd {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("binding dispatched %d times", count)
		}
	}
	assertSafeFortiTree(t, err)
}

type cancelFortiReceipt struct {
	io.Reader
	cancel context.CancelFunc
}

func (r cancelFortiReceipt) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.cancel()
	return n, err
}

func TestFortiGateSSHCancelBeforeSecondBindingDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// Deliver the final VPN prompt and cancel before any administrator
	// command can be dispatched. c.ask has the completed receipt; its next
	// invocation must check cancellation before writing.
	r := io.MultiReader(strings.NewReader("FGT1 (settings) # FGT1 (settings) # "), cancelFortiReceipt{strings.NewReader("FGT1 # "), cancel})
	var writes strings.Builder
	c := &fortiCLI{r: bufio.NewReader(r), w: &writes, host: "FGT1"}
	d := &Device{cfg: Config{AdminGUI: true, SSLVPN: true}}
	err := d.bindSSH(ctx, c, "fixture")
	var refused interface{ DeviceRefused() }
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) || errors.As(err, &refused) || writes.String() != "config vpn ssl settings\rset servercert \"fixture\"\rend\r" {
		t.Fatalf("canceled partial binding was not preserved: %v, %q", err, writes.String())
	}
}

func TestFortiGateSSHPasswordNeededAfterVPN(t *testing.T) {
	var writes strings.Builder
	c := &fortiCLI{r: bufio.NewReader(strings.NewReader("FGT1 (settings) # FGT1 (settings) # FGT1 # FGT1 (global) # " + adminPasswordPrompt)), w: &writes, host: "FGT1"}
	d := &Device{cfg: Config{AdminGUI: true, SSLVPN: true}}
	err := d.bindSSH(t.Context(), c, "fixture")
	var needed passwordNeeded
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.As(err, &needed) || !strings.Contains(err.Error(), "CERTPUSH_FORTIGATE_SSH_PASSWORD") || writes.String() != "config vpn ssl settings\rset servercert \"fixture\"\rend\rconfig system global\rset admin-server-cert \"fixture\"\r" {
		t.Fatalf("missing password outcome lost or another command sent: %v, %q", err, writes.String())
	}
}
