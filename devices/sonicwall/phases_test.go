package sonicwall

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const sonicPrefix = "/api/sonicos/"

// Only store the operation name; the 7.0 import URL can carry a passphrase.
func sonicPhase(r *http.Request) string {
	path := strings.TrimPrefix(r.URL.Path, sonicPrefix)
	switch {
	case path == "auth" && r.Method == http.MethodPost:
		return "login"
	case path == "auth" && r.Method == http.MethodDelete:
		return "logout"
	case path == "config/pending" && r.Method == http.MethodGet:
		return "pending"
	case path == "config/pending" && r.Method == http.MethodDelete:
		return "cancel staged settings"
	case path == "config/pending" && r.Method == http.MethodPost:
		return "commit"
	case strings.HasPrefix(path, "import/certificates/cert-key-pair/name/") && r.Method == http.MethodPut:
		return "import"
	case path == "administration/global" && r.Method == http.MethodPut:
		return "stage setting"
	case path == "administration/global" && r.Method == http.MethodGet:
		return "read back"
	default:
		return "unrecognized"
	}
}

type sonicPhaseTrace struct {
	mu    sync.Mutex
	steps []string
}

func (tr *sonicPhaseTrace) add(step string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.steps = append(tr.steps, step)
}

func (tr *sonicPhaseTrace) check(t *testing.T, want []string) {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if !slices.Equal(tr.steps, want) {
		t.Fatalf("got phases %v, want %v", tr.steps, want)
	}
}

func sonicPhaseDevice(t *testing.T, srv *httptest.Server, form string) *Device {
	t.Helper()
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw",
		HTTPClient: srv.Client(), ImportForm: form})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A fixture signals the exact request before withholding its reply. The
// SonicOS API defines login, staged configuration, commit, and logout:
// https://www.sonicwall.com/support/knowledge-base/kA1VN0000000FGr0AM
func TestSonicWallCancellationAtRequestBoundaries(t *testing.T) {
	leaf, key := testcert.SelfSigned("firewall.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, form := range []string{"7.0", "7.3"} {
		t.Run(form, func(t *testing.T) {
			for _, tc := range []struct {
				stop string
				want []string
			}{
				{"login", []string{"login"}},
				{"pending", []string{"login", "pending", "logout"}},
				{"import", []string{"login", "pending", "import", "logout"}},
				{"stage setting", []string{"login", "pending", "import", "stage setting", "cancel staged settings", "logout"}},
				{"commit", []string{"login", "pending", "import", "stage setting", "commit", "logout"}},
				{"read back", []string{"login", "pending", "import", "stage setting", "commit", "read back", "logout"}},
			} {
				t.Run(tc.stop, func(t *testing.T) {
					f := &fakeSonicOS{mgmtCert: "fixture-original", v73: form == "7.3", imported: make(map[string]string)}
					var trace sonicPhaseTrace
					reached, release := make(chan struct{}, 1), make(chan struct{})
					srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						step := sonicPhase(r)
						trace.add(step)
						if step != tc.stop {
							f.handler(w, r)
							return
						}
						_, _ = io.Copy(io.Discard, r.Body)
						select {
						case reached <- struct{}{}:
						default:
						}
						select {
						case <-r.Context().Done():
						case <-release:
						}
					}))
					defer srv.Close()
					defer close(release)
					d := sonicPhaseDevice(t, srv, form)
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					done := make(chan error, 1)
					go func() { done <- d.Install(ctx, cert) }()
					select {
					case <-reached:
						cancel()
					case err := <-done:
						t.Fatalf("finished before the expected phase: %v", err)
					case <-ctx.Done():
						t.Fatal("the expected request did not arrive")
					}
					select {
					case err := <-done:
						if tc.stop == "read back" {
							// The commit already returned success before
							// the optional readback was interrupted.
							if err != nil {
								t.Fatalf("an interrupted readback changed a confirmed result: %v", err)
							}
						} else if !errors.Is(err, context.Canceled) {
							t.Fatalf("did not preserve cancellation: %v", err)
						} else if tc.stop == "commit" && !strings.Contains(err.Error(), "can't tell whether the commit took effect") {
							t.Fatalf("the in-flight commit outcome was not left open: %v", err)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("the canceled install did not return")
					}
					trace.check(t, tc.want)
					f.mu.Lock()
					defer f.mu.Unlock()
					if (f.mgmtCert != "fixture-original") != (tc.stop == "read back") {
						t.Fatal("unexpected web management certificate state")
					}
				})
			}
		})
	}
}

// A synthetic session expires after a confirmed import or after staging:
// the refused request does not mutate the active setting or replay an upload.
func TestSonicWallSessionExpiresBeforeCommit(t *testing.T) {
	for _, stop := range []string{"stage setting", "commit"} {
		t.Run(stop, func(t *testing.T) {
			f := &fakeSonicOS{mgmtCert: "fixture-original", v73: true, imported: make(map[string]string)}
			var trace sonicPhaseTrace
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				step := sonicPhase(r)
				trace.add(step)
				if step == stop {
					_, _ = io.Copy(io.Discard, r.Body)
					f.mu.Lock()
					f.loggedIn, f.pending = false, ""
					f.mu.Unlock()
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = io.WriteString(w, `{"status":{"success":false,"info":[{"code":"E_UNAUTHORIZED","message":"fixture session expired"}]}}`)
					return
				}
				f.handler(w, r)
			}))
			defer srv.Close()
			d := sonicPhaseDevice(t, srv, "7.3")
			leaf, key := testcert.SelfSigned("firewall.example.test")
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), "E_UNAUTHORIZED") {
				t.Fatalf("a refused session was not reported: %v", err)
			}
			want := []string{"login", "pending", "import", "stage setting"}
			if stop == "commit" {
				want = append(want, "commit")
			}
			trace.check(t, append(want, "cancel staged settings", "logout"))
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.mgmtCert != "fixture-original" || f.imports != 1 {
				t.Fatal("expiry changed management or replayed the certificate upload")
			}
		})
	}
}

// An unreadable commit reply can precede a stale management read. Subsequent
// readbacks can confirm the new selection, but must not send another commit.
// https://www.sonicwall.com/support/knowledge-base/kA1VN0000000FGr0AM
func TestSonicWallStaleReadBackSettlesWithoutReplay(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "fixture-original", v73: true, imported: make(map[string]string), commitReply: "fixture incomplete"}
	var trace sonicPhaseTrace
	reads := 0
	var readsMu sync.Mutex
	srv := f.start(func(w http.ResponseWriter, r *http.Request) {
		step := sonicPhase(r)
		trace.add(step)
		if step == "read back" {
			readsMu.Lock()
			reads++
			stale := reads == 1
			readsMu.Unlock()
			if stale {
				_, _ = io.WriteString(w, `{"administration":{"web_management":{"certificate":{"name":"fixture-original"}}}}`)
				return
			}
		}
		f.handler(w, r)
	})
	defer srv.Close()
	d := sonicPhaseDevice(t, srv, "7.3")
	d.cfg.settle = 3 * time.Second
	leaf, key := testcert.SelfSigned("firewall.example.test")
	f.serving(t, leaf, key)
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err != nil {
		t.Fatalf("a later readback should confirm the commit: %v", err)
	}
	trace.check(t, []string{"login", "pending", "import", "stage setting", "commit", "read back", "read back", "logout"})
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mgmtCert == "fixture-original" || f.imports != 1 {
		t.Fatal("the later readback did not confirm the one staged certificate")
	}
}

type sonicBoundaryTransport func(*http.Request) (*http.Response, error)

func (f sonicBoundaryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The stand-in accepts the request before its reply is interrupted. Only
// a confirmed commit (including a successful readback) may count as a
// completed renewal. A lost reply is never a reason to replay a write.
// https://www.sonicwall.com/support/knowledge-base/kA1VN0000000FGr0AM
func TestSonicWallLostReplyAtRequestBoundaries(t *testing.T) {
	leaf, key := testcert.SelfSigned("firewall.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, form := range []string{"7.0", "7.3"} {
		for _, stop := range []string{"login", "pending", "import", "stage setting", "commit", "read back", "logout"} {
			t.Run(form+"/"+stop, func(t *testing.T) {
				f := &fakeSonicOS{mgmtCert: "fixture-original", v73: form == "7.3", imported: make(map[string]string)}
				f.serving(t, leaf, key)
				srv := f.start(f.handler)
				defer srv.Close()
				client := *srv.Client()
				// The certificate changes under this client.
				base := client.Transport.(*http.Transport).Clone()
				base.TLSClientConfig.InsecureSkipVerify = true
				count := map[string]int{}
				lost := false
				client.Transport = sonicBoundaryTransport(func(r *http.Request) (*http.Response, error) {
					step := sonicPhase(r)
					count[step]++
					resp, err := base.RoundTrip(r)
					if err == nil && step == stop && !lost {
						lost = true
						_ = resp.Body.Close()
						return nil, io.ErrUnexpectedEOF
					}
					return resp, err
				})
				d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw",
					HTTPClient: &client, ImportForm: form, settle: 2 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(t.Context(), cert)
				wantSuccess := stop == "commit" || stop == "read back" || stop == "logout"
				if !lost || (err == nil) != wantSuccess || count["import"] > 1 || count["commit"] > 1 {
					t.Fatalf("unexpected result at %s (lost %t, calls %v): %v", stop, lost, count, err)
				}
				if stop == "commit" && count["read back"] == 0 {
					t.Fatal("a commit with no reply was not read back")
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if (f.mgmtCert != "fixture-original") != wantSuccess {
					t.Fatal("fake management binding changed before a commit or did not change after it")
				}
			})
		}
	}
}

// Delay each reply from login through logout on the stand-in. The two
// import forms still follow the same staged-configuration sequence.
// https://www.sonicwall.com/support/knowledge-base/kA1VN0000000FGr0AM
func TestSonicWallSlowRepliesAtRequestBoundaries(t *testing.T) {
	leaf, key := testcert.SelfSigned("firewall.example.test")
	for _, form := range []string{"7.0", "7.3"} {
		t.Run(form, func(t *testing.T) {
			f := &fakeSonicOS{mgmtCert: "fixture-original", v73: form == "7.3", imported: make(map[string]string)}
			var trace sonicPhaseTrace
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				trace.add(sonicPhase(r))
				select {
				case <-time.After(8 * time.Millisecond):
					f.handler(w, r)
				case <-r.Context().Done():
				}
			}))
			defer srv.Close()
			d := sonicPhaseDevice(t, srv, form)
			if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
				t.Fatal(err)
			}
			trace.check(t, []string{"login", "pending", "import", "stage setting", "commit", "read back", "logout"})
		})
	}
}

// A transport may deliver a complete but inconclusive HTTP reply even
// though the caller canceled concurrently. Make that ordering explicit
// rather than relying on which event the real transport observes first.
func TestSonicWallCanceledUnconfirmedReply(t *testing.T) {
	leaf, key := testcert.SelfSigned("firewall.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, tc := range []struct {
		name, step, reply                 string
		cancel, unknown, refused, success bool
		want                              []string
	}{
		{"empty stage reply", "stage setting", "", true, true, false, false, []string{"login", "pending", "import", "stage setting", "cancel staged settings", "logout"}},
		{"malformed import reply", "import", "fixture-private-reply", true, true, false, false, []string{"login", "pending", "import", "logout"}},
		{"uncanceled stage reply", "stage setting", "", false, true, false, false, []string{"login", "pending", "import", "stage setting", "cancel staged settings", "logout"}},
		{"explicit stage refusal", "stage setting", `{"status":{"success":false}}`, true, false, true, false, []string{"login", "pending", "import", "stage setting", "cancel staged settings", "logout"}},
		{"confirmed commit", "commit", "", true, false, false, true, []string{"login", "pending", "import", "stage setting", "commit", "read back", "logout"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSonicOS{mgmtCert: "fixture-original", v73: true, imported: make(map[string]string)}
			srv := httptest.NewTLSServer(http.HandlerFunc(f.handler))
			defer srv.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := *srv.Client()
			base := client.Transport
			var trace sonicPhaseTrace
			client.Transport = sonicBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				step := sonicPhase(r)
				trace.add(step)
				if step != tc.step {
					return base.RoundTrip(r)
				}
				if tc.success {
					resp, err := base.RoundTrip(r)
					if err != nil {
						return nil, err
					}
					// Buffer the confirmed receipt before cancellation so
					// the caller still receives the complete reply.
					body, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err != nil {
						return nil, err
					}
					resp.Body = io.NopCloser(strings.NewReader(string(body)))
					cancel()
					return resp, nil
				}
				if r.Body != nil {
					_, _ = io.Copy(io.Discard, r.Body)
					_ = r.Body.Close()
				}
				if tc.cancel {
					cancel()
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.reply))}, nil
			})
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: &client, ImportForm: "7.3"})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, cert)
			if tc.success {
				if err != nil {
					t.Fatalf("confirmed result changed: %v", err)
				}
			} else if err == nil || errors.Is(err, errResultUnconfirmed) != tc.unknown || errors.Is(err, errReported) != tc.refused ||
				errors.Is(err, context.Canceled) != (tc.cancel && tc.unknown) || strings.Contains(err.Error(), "fixture-private-reply") {
				t.Fatalf("unexpected result classification: %v", err)
			}
			trace.check(t, tc.want)
		})
	}
}

// The same parser must retain a deadline marker if the transport returns
// an ambiguous buffered reply despite an already expired request context.
func TestSonicWallExpiredDeadlineUnconfirmedReply(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	client := &http.Client{Transport: sonicBoundaryTransport(func(r *http.Request) (*http.Response, error) {
		if !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			t.Fatal("fixture expected an expired deadline")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	d, err := New(Config{BaseURL: "https://firewall.example.test", Username: "admin", Password: "pw", HTTPClient: client, ImportForm: "7.3"})
	if err != nil {
		t.Fatal(err)
	}
	s := &session{d: d, client: d.newClient()}
	_, err = s.do(ctx, http.MethodPut, sonicPrefix+"administration/global", "", nil)
	if !errors.Is(err, errResultUnconfirmed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected an unconfirmed result with deadline marker: %v", err)
	}
}
