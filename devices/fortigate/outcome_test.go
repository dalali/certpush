package fortigate

import (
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
