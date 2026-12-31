package sonicwall

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

const privateReply = "fixture-remote-private-text"

func assertSafeSonicTree(t *testing.T, err error, private string) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), private) || strings.Contains(devmsg.Safe(err), private) {
		t.Fatal("private device text survived in the error tree")
	}
	var status *httpx.StatusError
	if errors.As(err, &status) && status.Body != "" {
		t.Fatal("raw HTTP response body survived in the error tree")
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertSafeSonicTree(t, child, private)
		}
	case interface{ Unwrap() error }:
		assertSafeSonicTree(t, e.Unwrap(), private)
	}
}

// Complete opaque HTTP replies do not positively reject a commit. The
// stand-in may have applied it before replying, or not applied it. Read
// back only, and never replay or cancel the unknown commit.
func TestOpaqueCommitStatusesDoNotCancelOrReplay(t *testing.T) {
	for _, code := range []int{307, 408, 422, 429, 500, 503} {
		for _, applied := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/applied=%t", code, applied), func(t *testing.T) {
				leaf, key := testcert.SelfSigned("firewall.example.test")
				f := &fakeSonicOS{t: t, mgmtCert: "fixture-original", v73: true, imported: make(map[string]string)}
				f.serving(t, leaf, key)
				srv := f.start(f.handler)
				defer srv.Close()
				client := *srv.Client()
				base := client.Transport
				var trace sonicPhaseTrace
				client.Transport = sonicBoundaryTransport(func(r *http.Request) (*http.Response, error) {
					step := sonicPhase(r)
					trace.add(step)
					if step != "commit" {
						return base.RoundTrip(r)
					}
					if applied {
						resp, err := base.RoundTrip(r)
						if err != nil {
							return nil, err
						}
						_ = resp.Body.Close()
					}
					h := make(http.Header)
					if code == 307 {
						h.Set("Location", r.URL.String())
					}
					return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(privateReply)), Request: r}, nil
				})
				settle := 250 * time.Millisecond
				if applied {
					// A successful readback can need several local TLS connections
					// under the concurrent race suite. Keep the negative budget short.
					settle = 2 * time.Second
				}
				d, err := New(Config{BaseURL: srv.URL, logoutWait: 100 * time.Millisecond, Username: "admin", Password: "pw", HTTPClient: &client, ImportForm: "7.3", settle: settle})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
				if applied {
					if err != nil {
						t.Fatalf("exact accepted readback not acknowledged: %v", err)
					}
				} else {
					var refusal interface{ DeviceRefused() }
					if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refusal) {
						t.Fatalf("opaque commit misclassified: %v", err)
					}
					assertSafeSonicTree(t, err, privateReply)
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if (f.mgmtCert != "fixture-original") != applied || f.imports != 1 {
					t.Fatal("unexpected mutation of active setting")
				}
				var commits, cancels, logouts, logins int
				trace.mu.Lock()
				defer trace.mu.Unlock()
				for _, step := range trace.steps {
					if step == "commit" {
						commits++
					}
					if step == "cancel staged settings" {
						cancels++
					}
					if step == "logout" {
						logouts++
					}
					if step == "login" {
						logins++
					}
				}
				if commits != 1 || cancels != 0 || logins != 1 || (logouts == 1) != applied {
					t.Fatal("opaque commit was replayed or cancelled")
				}
			})
		}
	}
}

func TestOpaqueStageStatusesDoNotCancelOrCommit(t *testing.T) {
	for _, code := range []int{307, 408, 422, 429, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			f := &fakeSonicOS{t: t, mgmtCert: "fixture-original", v73: true, imported: make(map[string]string)}
			srv := f.start(f.handler)
			defer srv.Close()
			client := *srv.Client()
			base := client.Transport
			var trace sonicPhaseTrace
			client.Transport = sonicBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				step := sonicPhase(r)
				trace.add(step)
				resp, err := base.RoundTrip(r)
				if err != nil || step != "stage setting" {
					return resp, err
				}
				_ = resp.Body.Close()
				h := make(http.Header)
				if code == 307 {
					h.Set("Location", r.URL.String())
				}
				return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(privateReply)), Request: r}, nil
			})
			d, err := New(Config{BaseURL: srv.URL, logoutWait: 100 * time.Millisecond, Username: "admin", Password: "pw", HTTPClient: &client, ImportForm: "7.3"})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("firewall.example.test")
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			var refusal interface{ DeviceRefused() }
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refusal) {
				t.Fatalf("opaque setting response misclassified: %v", err)
			}
			assertSafeSonicTree(t, err, privateReply)
			trace.check(t, []string{"login", "pending", "import", "stage setting"})
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.mgmtCert != "fixture-original" {
				t.Fatal("active management changed before commit")
			}
		})
	}
}

func TestSonicOSRefusalAndCleanupDisposition(t *testing.T) {
	for _, kind := range []string{"acknowledged", "refused", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			f := &fakeSonicOS{t: t, mgmtCert: "fixture-original", v73: true, imported: make(map[string]string)}
			srv := f.start(f.handler)
			defer srv.Close()
			client := *srv.Client()
			base := client.Transport
			var trace sonicPhaseTrace
			client.Transport = sonicBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				step := sonicPhase(r)
				trace.add(step)
				if step == "logout" || step == "cancel staged settings" {
					return nil, io.ErrUnexpectedEOF
				}
				if step == "commit" && kind != "acknowledged" {
					if kind == "refused" {
						return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"status":{"success":false,"info":[{"code":"E_ERROR","message":"` + privateReply + `"},{"code":"` + privateReply + `","message":"ignored"}]}}`)), Request: r}, nil
					}
					return &http.Response{StatusCode: 500, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(privateReply)), Request: r}, nil
				}
				return base.RoundTrip(r)
			})
			d, err := New(Config{BaseURL: srv.URL, logoutWait: 100 * time.Millisecond, Username: "admin", Password: "pw", HTTPClient: &client, ImportForm: "7.3", settle: 100 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("firewall.example.test")
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			var refusal interface{ DeviceRefused() }
			if errors.Is(err, certpush.ErrInstallCleanupIncomplete) != (kind == "acknowledged") || errors.Is(err, certpush.ErrOutcomeUnknown) != (kind == "unknown") || errors.As(err, &refusal) != (kind == "refused") || errors.Is(err, io.ErrUnexpectedEOF) != (kind != "unknown") {
				t.Fatalf("cleanup changed primary disposition: %v", err)
			}
			assertSafeSonicTree(t, err, privateReply)
			f.mu.Lock()
			defer f.mu.Unlock()
			if (f.mgmtCert != "fixture-original") != (kind == "acknowledged") {
				t.Fatal("unexpected management setting")
			}
		})
	}
}

func TestSonicWallNullPendingDoesNotAuthorizeImports(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "fixture-original", foreignPending: "null"}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("firewall.example.test")
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || f.imports != 0 || f.mgmtCert != "fixture-original" {
		t.Fatalf("invalid pending read allowed a change or became a publication marker: %v", err)
	}
}

// Even if an override login was originally authorized, recovery must not
// replace that session while an ambiguous commit might still be executing.
func TestUnclearCommitNeverReauthenticatesOrLogsOutBeforeSettlement(t *testing.T) {
	for _, reason := range []string{"readback refused", "pending flag"} {
		t.Run(reason, func(t *testing.T) {
			leaf, key := testcert.SelfSigned("firewall.example.test")
			f := &fakeSonicOS{t: t, mgmtCert: "fixture-original", v73: true, imported: make(map[string]string), commitReply: "fixture opaque commit"}
			f.serving(t, leaf, key)
			srv := f.start(f.handler)
			defer srv.Close()
			client := *srv.Client()
			base := client.Transport
			committed := false
			var trace sonicPhaseTrace
			client.Transport = sonicBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				step := sonicPhase(r)
				trace.add(step)
				if committed && step == "read back" && reason == "readback refused" {
					return &http.Response{StatusCode: 401, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"status":{"success":false,"info":[{"code":"E_UNAUTHORIZED"}]}}`)), Request: r}, nil
				}
				if committed && step == "pending" && reason == "pending flag" {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"status":{"success":true,"cli":{"pending_config":true}}}`)), Request: r}, nil
				}
				resp, err := base.RoundTrip(r)
				if step == "commit" {
					committed = true
				}
				return resp, err
			})
			d, err := New(Config{BaseURL: srv.URL, logoutWait: 100 * time.Millisecond, Username: "admin", Password: "pw", HTTPClient: &client, ImportForm: "7.3", Override: true, settle: 150 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.Is(err, certpush.ErrInstallCleanupIncomplete) || !strings.Contains(devmsg.Safe(err), "API session retained") {
				t.Fatalf("unsettled session misclassified: %v", err)
			}
			trace.mu.Lock()
			defer trace.mu.Unlock()
			logins := 0
			for _, step := range trace.steps {
				if step == "login" {
					logins++
				}
				if step == "logout" || step == "cancel staged settings" {
					t.Fatal("unsettled session ended or canceled")
				}
			}
			if logins != 1 {
				t.Fatal("unclear commit initiated a replacement login")
			}
		})
	}
}

func TestLogoutRetriesOnlyPredispatchDialFailure(t *testing.T) {
	f := &fakeSonicOS{t: t, mgmtCert: "fixture-original", v73: true, imported: make(map[string]string)}
	srv := f.start(f.handler)
	defer srv.Close()
	client := *srv.Client()
	base := client.Transport
	attempts := 0
	client.Transport = sonicBoundaryTransport(func(r *http.Request) (*http.Response, error) {
		if sonicPhase(r) == "logout" {
			attempts++
			if attempts == 1 {
				return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
			}
		}
		return base.RoundTrip(r)
	})
	d, err := New(Config{BaseURL: srv.URL, logoutWait: 100 * time.Millisecond, Username: "admin", Password: "pw", HTTPClient: &client, ImportForm: "7.3"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("firewall.example.test")
	err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err != nil || attempts != 2 || strings.Count(strings.Join(f.calls, "\n"), "DELETE /api/sonicos/auth") != 1 {
		t.Fatalf("safe predispatch cleanup retry not confirmed: %v", err)
	}
}
