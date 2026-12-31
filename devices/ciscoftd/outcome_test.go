package ciscoftd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

const privateFTDReply = "fixture-remote-secret"

func assertSafeFTDError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), privateFTDReply) || strings.Contains(devmsg.Safe(err), privateFTDReply) {
		t.Fatal("device response escaped safe diagnostic")
	}
	var status *httpx.StatusError
	if errors.As(err, &status) && status.Body != "" {
		t.Fatal("raw response body escaped in returned cause")
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertSafeFTDError(t, child)
		}
	case interface{ Unwrap() error }:
		assertSafeFTDError(t, e.Unwrap())
	}
}

func ftdResponse(req *http.Request, code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: req}
}

// Every mutation's missing receipt is ambiguous, not a reason to repeat
// that mutation or progress to the next stage. The fake applies the request
// before losing the receipt for each ambiguous case.
func TestFTDStagedAndDeploymentReceipts(t *testing.T) {
	for _, path := range []string{"/object/internalcertificates", "/object/externalcacertificates", "/operational/deploy"} {
		for _, tc := range []struct {
			name           string
			code           int
			body           string
			apply, unknown bool
		}{
			{"drop", 0, "", true, true},
			{"server error", 500, privateFTDReply, true, true},
			{"timeout status", 408, privateFTDReply, true, true},
			{"throttled intermediary", 429, privateFTDReply, true, true},
			{"redirect", 307, privateFTDReply, true, true},
			{"malformed", 200, "{" + privateFTDReply, true, true},
			{"missing id", 200, "{}", true, true},
			{"relative id", 200, `{"id":".."}`, true, true},
			{"refused", 422, privateFTDReply, false, false},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				f := newFDM()
				calls := 0
				d := dev(t, f, func(c *Config) {
					client := *c.HTTPClient
					base := client.Transport
					client.Transport = fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
						if r.Method != http.MethodPost || strings.TrimPrefix(r.URL.Path, "/api/fdm/latest") != path {
							return base.RoundTrip(r)
						}
						calls++
						if tc.apply {
							resp, err := base.RoundTrip(r)
							if err != nil {
								return nil, err
							}
							_ = resp.Body.Close()
						}
						if tc.code == 0 {
							return nil, io.ErrUnexpectedEOF
						}
						resp := ftdResponse(r, tc.code, tc.body)
						if tc.code == 307 {
							resp.Header.Set("Location", r.URL.String())
						}
						return resp, nil
					})
					c.HTTPClient = &client
				})
				err := d.Install(t.Context(), certificate(t))
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown ||
					errors.Is(err, certpush.ErrInstallCleanupIncomplete) || calls != 1 {
					t.Fatalf("wrong disposition or repeated mutation: %v (%d requests)", err, calls)
				}
				if tc.code >= 300 {
					var status devmsg.HTTPStatuser
					if !errors.As(err, &status) || status.HTTPStatus() != tc.code {
						t.Fatal("safe HTTP status not preserved")
					}
				}
				assertSafeFTDError(t, err)
				f.mu.Lock()
				defer f.mu.Unlock()
				wantDeploys := 0
				if path == "/operational/deploy" && tc.apply {
					wantDeploys = 1
				}
				if f.deploys != wantDeploys || f.deployed != "d1" || f.internal["d1"] == nil {
					t.Fatal("unexpected deployment or removal of current object")
				}
				for _, call := range f.calls {
					if strings.HasPrefix(call, "DELETE ") || strings.HasPrefix(call, "GET /operational/deploy/") ||
						(path != "/operational/deploy" && strings.HasPrefix(call, "PUT ")) {
						t.Fatal("progressed after unconfirmed mutation")
					}
				}
			})
		}
	}
}

func TestFTDDeploymentAcceptedButUnconfirmed(t *testing.T) {
	for _, tc := range []struct {
		name       string
		code       int
		body       string
		tlsFailure bool
	}{
		{"poll forbidden", 403, privateFTDReply, false},
		{"poll missing", 404, privateFTDReply, false},
		{"poll server error", 500, privateFTDReply, false},
		{"poll TLS error", 0, "", true},
		{"unknown terminal state", 200, `{"id":"job1","state":"` + privateFTDReply + `","endTime":1}`, false},
		{"mismatched job", 200, `{"id":"` + privateFTDReply + `","state":"DEPLOYED","endTime":1}`, false},
		{"terminal without completion", 200, `{"id":"job1","state":"DEPLOYED","endTime":-1}`, false},
		{"contradictory state", 200, `{"id":"job1","state":"DEPLOYING","endTime":1}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFDM()
			polls := 0
			d := dev(t, f, func(c *Config) {
				client := *c.HTTPClient
				base := client.Transport
				client.Transport = fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/operational/deploy/") {
						return base.RoundTrip(r)
					}
					polls++
					if tc.tlsFailure {
						return nil, &tls.CertificateVerificationError{Err: errors.New(privateFTDReply)}
					}
					return ftdResponse(r, tc.code, tc.body), nil
				})
				c.HTTPClient = &client
			})
			err := d.Install(t.Context(), certificate(t))
			var refusal interface{ DeviceRefused() }
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refusal) || polls != 1 || f.deploys != 1 {
				t.Fatalf("accepted but unconfirmed deployment misclassified: %v", err)
			}
			assertSafeFTDError(t, err)
		})
	}
}

func TestFTDPreDispatchCancellationDoesNotInventUnknown(t *testing.T) {
	f := newFDM()
	d := dev(t, f, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := d.deploy(ctx, &session{d: d, token: "fixture"})
	if err == nil || !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) || f.deploys != 0 || len(f.calls) != 0 {
		t.Fatalf("pre-dispatch cancellation misclassified: %v", err)
	}
}

func TestFTDAmbiguousCleanupDeletionDoesNotDeployOrContinue(t *testing.T) {
	f := newFDM()
	f.internal["old-a"] = earlier(t, "old-a")
	f.internal["old-b"] = earlier(t, "old-b")
	deletes := 0
	d := dev(t, f, func(c *Config) {
		client := *c.HTTPClient
		base := client.Transport
		client.Transport = fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
			resp, err := base.RoundTrip(r)
			if err != nil || r.Method != http.MethodDelete {
				return resp, err
			}
			deletes++
			_ = resp.Body.Close()
			return nil, io.ErrUnexpectedEOF
		})
		c.HTTPClient = &client
	})
	err := d.Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrInstallCleanupIncomplete) || errors.Is(err, certpush.ErrOutcomeUnknown) ||
		deletes != 1 || f.deploys != 1 || f.deployed == "d1" {
		t.Fatalf("ambiguous cleanup lost primary acknowledgment or provoked another mutation: %v", err)
	}
	assertSafeFTDError(t, err)
}

// An empty or malformed list is not equivalent to an authoritative empty
// pending-change set. After the setting write, this must remain unknown
// rather than skip deployment or deploy other unseen changes.
func TestFTDIncompletePendingListIsNotEmpty(t *testing.T) {
	for _, body := range []string{"", "{}", `{"items":[]}`, `{"paging":{"count":0,"offset":0}}`, `{"items":[],"paging":{"count":1,"offset":0}}`, `{"items":null,"paging":{"count":0,"offset":0}}`, `{"items":[],"paging":{"count":0}}`} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprint(after)+"/"+body, func(t *testing.T) {
				f := newFDM()
				armed := !after
				d := dev(t, f, func(c *Config) {
					client := *c.HTTPClient
					base := client.Transport
					client.Transport = fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
						if r.Method == http.MethodPut {
							armed = true
						}
						if armed && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/operational/pendingchanges") {
							return ftdResponse(r, 200, body), nil
						}
						return base.RoundTrip(r)
					})
					c.HTTPClient = &client
					c.readBack = 100 * time.Millisecond
				})
				err := d.Install(t.Context(), certificate(t))
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != after || f.deploys != 0 || f.deployed != "d1" {
					t.Fatalf("incomplete list treated as a confirmed empty result: %v", err)
				}
			})
		}
	}
}

// A second page cannot count the same first pending entity as evidence
// that all expected changes were seen. Test both stale and falsely changed
// paging.offset, after the actual setting PUT as well as before it.
func TestFTDRepeatedPendingPageCannotAuthorizeDeploy(t *testing.T) {
	for _, after := range []bool{false, true} {
		for _, falseOffset := range []bool{false, true} {
			t.Run(fmt.Sprintf("after=%t/falseOffset=%t", after, falseOffset), func(t *testing.T) {
				f := newFDM()
				armed := !after
				d := dev(t, f, func(c *Config) {
					client := *c.HTTPClient
					base := client.Transport
					client.Transport = fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
						if r.Method == http.MethodPut {
							armed = true
						}
						if armed && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/operational/pendingchanges") {
							offset := "0"
							if falseOffset {
								offset = r.URL.Query().Get("offset")
							}
							return ftdResponse(r, 200, `{"items":[{"entityId":"fixture-own","entityName":"certpush-owned","entityType":"internalcertificate"}],"paging":{"count":2,"offset":`+offset+`}}`), nil
						}
						return base.RoundTrip(r)
					})
					c.HTTPClient = &client
					c.readBack = 100 * time.Millisecond
				})
				err := d.Install(t.Context(), certificate(t))
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != after || f.deploys != 0 || f.deployed != "d1" {
					t.Fatalf("repeated page treated as complete: %v", err)
				}
			})
		}
	}
}

// Pending entities are not unique change IDs: multiple changes may affect
// one entity. A valid complete page must still be checked and may contain
// repeated entity IDs. Offset/count and repeated-page guards remain.
func TestFTDCompletePendingListAllowsMultipleChangesToOneEntity(t *testing.T) {
	f := newFDM()
	f.pending = append(f.pending,
		map[string]string{"id": "web1", "name": "WebUICertificate", "type": "webuicertificate"},
		map[string]string{"id": "web1", "name": "WebUICertificate", "type": "webuicertificate"})
	d := dev(t, f, nil)
	if err := d.Install(t.Context(), certificate(t)); err != nil || f.deploys != 1 {
		t.Fatalf("complete list of own changes was not reconciled: %v", err)
	}
}
