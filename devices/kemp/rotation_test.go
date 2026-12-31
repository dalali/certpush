package kemp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

func issuedForTest(rsa bool) certpush.Certificate {
	leaf, chain, key := testcert.Issued(rsa, devtest.Domain)
	return certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
}

// Progress documents RSA and EC certificates, a separately assigned virtual
// service, and certificate replacement in the SSL Properties guide:
// https://docs.progress.com/bundle/loadmaster-configuration-guide-web-user-interface-wui-ga/page/SSL-Properties.html
func TestNamedCertificateRotatesAcrossKeyTypesAndChains(t *testing.T) {
	var log strings.Builder
	e := devtest.Start(t, "kemp", fakedev.Options{Log: &log})
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	otherCfg := cfg
	otherCfg.CertName = "fixture-other"
	other, err := New(otherCfg)
	if err != nil {
		t.Fatal(err)
	}
	first := issuedForTest(true)
	changed := issuedForTest(false)
	back := issuedForTest(true)
	leaf, key := testcert.SelfSigned(devtest.Domain)
	bare := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	wantTarget := 0
	for _, tc := range []struct {
		name string
		want certpush.Certificate
		cut  bool
	}{
		{"first RSA", first, false},
		{"unchanged RSA", first, false},
		{"RSA to EC and changed intermediate", changed, true},
		{"EC to RSA and changed intermediate", back, true},
		{"EC without intermediates", bare, false},
		{"old chain reused", first, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := e.SetFaults(); err != nil {
				t.Fatal(err)
			}
			if tc.cut {
				if err := e.SetFaults("cut"); err != nil {
					t.Fatal(err)
				}
			}
			wantTarget++
			err := d.Install(t.Context(), tc.want)
			if tc.cut {
				if err == nil || !strings.Contains(err.Error(), "addcert") {
					t.Fatalf("want an interrupted final reply, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			wantLen := 1
			if len(tc.want.ChainPEM) != 0 {
				wantLen = 2
			}
			if n := devtest.Serves(t, d, tc.want); n != wantLen {
				t.Fatalf("served %d certificates, want %d", n, wantLen)
			}
			if wantLen == 2 {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				got, err := certpush.ServedChain(ctx, d.Address(), devtest.Domain)
				want, parseErr := certpush.LeafFromPEM(tc.want.ChainPEM)
				if err != nil || parseErr != nil || len(got) != wantLen || !got[1].Equal(want) {
					t.Fatalf("did not serve the intended intermediate: %v", err)
				}
			}
			if tc.name == "first RSA" {
				if err := other.Install(t.Context(), bare); err != nil {
					t.Fatal(err)
				}
				if n := devtest.Serves(t, d, first); n != 2 {
					t.Fatal("an unrelated named certificate changed the target service")
				}
			}
		})
	}
	e.Close()
	trace := log.String()
	target := fmt.Sprintf("POST /access/addcert cert=%q replace=\"1\"", cfg.CertName)
	// The other name is new: one refused replacement, then one addition.
	if strings.Count(trace, target) != wantTarget || strings.Count(trace, "POST /access/addcert cert=\"fixture-other\"") != 2 ||
		strings.Count(trace, "POST /access/addcert cert=\"fixture-other\" replace=\"\"") != 1 {
		t.Fatal("a replacement was replayed or targeted the wrong name")
	}
	if strings.Contains(trace, "DELETE ") || strings.Contains(trace, "/access/del") {
		t.Fatal("renewal removed a certificate instead of replacing the named pair")
	}
}

// The loopback fake signals the request stage before cancellation. The
// certificate upload and XML result conventions follow the public API guide:
// https://loadmasterapiv1.docs.progress.com/
func TestCancellationAtKempRequestBoundaries(t *testing.T) {
	const stageICA = "POST /access/addintermediate"
	const stageRead = "GET /access/readintermediate"
	const stageLeaf = "POST /access/addcert"
	given := issuedForTest(false)
	for _, tc := range []struct {
		stop string
		want []string
	}{
		{stageICA, []string{stageICA}},
		{stageRead, []string{stageICA, stageRead}},
		{stageLeaf, []string{stageICA, stageLeaf}},
	} {
		t.Run(tc.stop, func(t *testing.T) {
			reached := make(chan struct{}, 1)
			release := make(chan struct{})
			var mu sync.Mutex
			var calls []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				stage := r.Method + " " + r.URL.Path
				mu.Lock()
				calls = append(calls, stage)
				mu.Unlock()
				if stage == tc.stop {
					select {
					case reached <- struct{}{}:
					default:
					}
					select {
					case <-r.Context().Done():
					case <-release:
					}
					return
				}
				if stage == stageICA && tc.stop == stageRead {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = io.WriteString(w, "<Response code=\"fail\"><Error>fixture already exists</Error></Response>")
					return
				}
				_, _ = io.WriteString(w, "<Response stat=\"200\" code=\"ok\"><Success>fixture accepted</Success></Response>")
			}))
			defer srv.Close()
			defer close(release)
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture-vs",
				HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- d.Install(ctx, given) }()
			select {
			case <-reached:
				cancel()
			case err := <-done:
				t.Fatalf("the install exited before the expected request: %v", err)
			case <-ctx.Done():
				t.Fatal("the expected request did not arrive")
			}
			select {
			case err := <-done:
				if err == nil || strings.Contains(err.Error(), "fixture-api") {
					t.Fatalf("want a safe error after cancellation, got %v", err)
				}
				if tc.stop != stageRead && !errors.Is(err, context.Canceled) {
					t.Fatalf("transport cancellation was not preserved: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the cancelled request did not return")
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, tc.want) {
				t.Fatalf("requests after cancellation: got %v, want %v", calls, tc.want)
			}
		})
	}
}

// The API requires authorization on each request, independently of earlier
// successes. The final replacement must not be replayed on refusal.
// https://loadmasterapiv1.docs.progress.com/
func TestAuthorizationLostBetweenChainAndLeaf(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/access/addintermediate" {
			_, _ = io.WriteString(w, "<Response stat=\"200\" code=\"ok\"><Success>fixture stored</Success></Response>")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture-vs",
		HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(t.Context(), issuedForTest(true))
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "fixture-api") {
		t.Fatalf("want a sealed authorization refusal: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(calls, []string{"POST /access/addintermediate", "POST /access/addcert"}) {
		t.Fatalf("unexpected requests after losing authorization: %v", calls)
	}
}

// The documented upload response carries an application-level result, not
// just an HTTP status. This is an original negative fixture with no result.
// https://docs.progress.com/bundle/loadmaster-technical-note-restful-api-programmer-guide-ltsf/page/Add-a-Certificate.html
func TestUnconfirmedKempUploadDoesNotReportSuccess(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"non-result XML", "<fixture-no-result/>"},
		{"missing result element", `<Response stat="200" code="ok"></Response>`},
		{"wrong status", `<Response stat="202" code="ok"><Success/></Response>`},
		{"missing result code", `<Response stat="200"><Success/></Response>`},
		{"malformed XML", `<Response stat="200" code="ok"><Success>`},
		{"trailing non-result XML", `<Response stat="200" code="ok"><Success/></Response><fixture/>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/access/addcert" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, tc.reply)
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture-vs",
				HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned(devtest.Domain)
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("want an unknown application outcome, got %v", err)
			}
			if calls.Load() != 1 {
				t.Fatalf("want one upload, got %d", calls.Load())
			}
			if strings.Contains(err.Error(), "fixture-no-result") {
				t.Fatal("the reply was included in the upload error")
			}
		})
	}
}

func TestMissingKeyStopsBeforeKempRequests(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request without a private key: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture-vs",
		HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	given := issuedForTest(false)
	given.KeyPEM = nil
	if err := d.Install(t.Context(), given); err == nil || !strings.Contains(err.Error(), "private key is required") {
		t.Fatalf("want local missing-key refusal: %v", err)
	}
}

// A lost reply is not a certificate refusal. The readback has to identify
// the same intermediate before the following leaf upload is allowed.
// https://loadmasterapiv1.docs.progress.com/
func TestKempInterruptedIntermediateReplies(t *testing.T) {
	const stageICA = "POST /access/addintermediate"
	const stageRead = "GET /access/readintermediate"
	const stageLeaf = "POST /access/addcert"
	given := issuedForTest(false)
	for _, tc := range []struct {
		name, cutAt string
		stored      bool
	}{
		{"lost add reply with the exact intermediate stored", stageICA, true},
		{"lost add reply without a stored intermediate", stageICA, false},
		{"lost intermediate readback reply", stageRead, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			var stored bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				stage := r.Method + " " + r.URL.Path
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, stage)
				if stage == stageICA {
					stored = tc.stored
				}
				if stage == tc.cutAt {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("could not interrupt the synthetic reply")
						return
					}
					_ = conn.Close()
					return
				}
				switch stage {
				case stageICA:
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = io.WriteString(w, "<Response code=\"fail\"><Error>fixture already stored</Error></Response>")
				case stageRead:
					if !stored {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					fmt.Fprintf(w, "<Response code=\"ok\"><Success><Data><certificate>%s</certificate></Data></Success></Response>", given.ChainPEM)
				case stageLeaf:
					_, _ = io.WriteString(w, "<Response stat=\"200\" code=\"ok\"><Success>fixture accepted</Success></Response>")
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture-vs",
				HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			err = d.Install(ctx, given)
			wantActivation := tc.cutAt == stageICA && tc.stored
			if (err == nil) != wantActivation {
				t.Fatalf("wrong result after incomplete reply: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(calls) < 2 || calls[0] != stageICA || calls[1] != stageRead {
				t.Fatalf("no readback after the refused or interrupted add: %v", calls)
			}
			if wantActivation {
				if !slices.Equal(calls, []string{stageICA, stageRead, stageLeaf}) {
					t.Fatalf("wrong order after positive readback: %v", calls)
				}
			} else {
				// The transport can retry an idempotent read on an idle
				// connection. No final upload or repeated add is allowed.
				for _, got := range calls[1:] {
					if got != stageRead {
						t.Fatalf("changed a certificate without readback: %v", calls)
					}
				}
			}
		})
	}
}

func TestKempIncompleteIntermediateReceiptRequiresReadBack(t *testing.T) {
	given := issuedForTest(false)
	for _, stored := range []bool{false, true} {
		t.Run(fmt.Sprintf("stored=%t", stored), func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				step := r.Method + " " + r.URL.Path
				mu.Lock()
				calls = append(calls, step)
				mu.Unlock()
				switch step {
				case "POST /access/addintermediate":
					_, _ = io.WriteString(w, "<Response stat=\"200\" code=\"ok\"/>")
				case "GET /access/readintermediate":
					if !stored {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					fmt.Fprintf(w, "<Response code=\"ok\"><Success><Data><certificate>%s</certificate></Data></Success></Response>", given.ChainPEM)
				case "POST /access/addcert":
					_, _ = io.WriteString(w, "<Response stat=\"200\" code=\"ok\"><Success/></Response>")
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture-vs",
				HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), given)
			want := []string{"POST /access/addintermediate", "GET /access/readintermediate"}
			if stored {
				want = append(want, "POST /access/addcert")
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("want an unknown outcome for an unconfirmed intermediate: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, want) {
				t.Fatalf("unexpected request sequence: %v", calls)
			}
		})
	}
}

// Hold each synthetic reply until the test releases it. The client must
// wait for the intermediate and any needed readback before the leaf, and
// wait for the leaf result before returning.
// https://loadmasterapiv1.docs.progress.com/
func TestKempWaitsForEachSlowReply(t *testing.T) {
	for _, readback := range []bool{false, true} {
		t.Run(fmt.Sprintf("readback=%t", readback), func(t *testing.T) {
			cert := issuedForTest(false)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			type step struct {
				path string
				goOn chan struct{}
			}
			reached := make(chan step, 3)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				s := step{r.URL.Path, make(chan struct{})}
				select {
				case reached <- s:
				case <-r.Context().Done():
					return
				}
				select {
				case <-s.goOn:
				case <-r.Context().Done():
					return
				}
				switch s.path {
				case "/access/addintermediate":
					if readback {
						w.WriteHeader(http.StatusUnprocessableEntity)
						_, _ = io.WriteString(w, `<Response code="fail"><Error>fixture exists</Error></Response>`)
						return
					}
				case "/access/readintermediate":
					fmt.Fprintf(w, `<Response code="ok"><Success><Data><certificate>%s</certificate></Data></Success></Response>`, cert.ChainPEM)
					return
				case "/access/addcert":
				default:
					t.Error("unexpected fixture request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = io.WriteString(w, `<Response stat="200" code="ok"><Success>fixture accepted</Success></Response>`)
			}))
			defer srv.Close()
			// Cancel before shutting down the fixture even when an assertion fails.
			defer cancel()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture-vs",
				HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- d.Install(ctx, cert) }()
			want := []string{"/access/addintermediate"}
			if readback {
				want = append(want, "/access/readintermediate")
			}
			want = append(want, "/access/addcert")
			for _, path := range want {
				select {
				case s := <-reached:
					if s.path != path {
						t.Fatalf("expected %s, got %s", path, s.path)
					}
					select {
					case err := <-done:
						t.Fatalf("returned while %s was still pending: %v", path, err)
					case next := <-reached:
						t.Fatalf("started %s while %s was still pending", next.path, path)
					default:
					}
					close(s.goOn)
				case err := <-done:
					t.Fatalf("exited before %s: %v", path, err)
				case <-ctx.Done():
					t.Fatalf("%s did not arrive: %v", path, ctx.Err())
				}
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case s := <-reached:
				t.Fatalf("unexpected repeated request %s", s.path)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}
