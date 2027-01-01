package eaton

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
)

// The synthetic session and CSR use the operations documented by Eaton:
// https://documenter.getpostman.com/view/7058770/2sAYBSjt7J
func TestGenerateCSRFinishesItsSession(t *testing.T) {
	const sessionToken = "fixture-csr-token"
	const linkedGenerate = csrGeneratePath
	const login, discovery, logout = "POST " + tokenPath, "GET " + webserverPath, "DELETE " + tokenPath
	csr := mustCSR(t)
	for _, tc := range []struct {
		name            string
		discoveryStatus int
		generate        string
		compliance      bool
		reject          bool
		cancel          bool
		wantError       string
	}{
		{"method unavailable uses documented path", 405, csrGeneratePath, false, false, false, ""},
		{"action link uses the advertised path", 200, linkedGenerate, true, false, false, ""},
		{"discovery unavailable stops without request", 503, "", true, false, false, "read web server certificate service"},
		{"rejected option reports compatibility hint", 200, linkedGenerate, true, true, false, "CERTPUSH_EATON_CABF_COMPLIANCE=false"},
		{"cancellation during generation retires token", 200, linkedGenerate, true, false, true, "generate CSR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var mu sync.Mutex
			var operations []string
			fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				step := r.Method + " " + r.URL.Path
				mu.Lock()
				operations = append(operations, step)
				mu.Unlock()
				if step != login && r.Header.Get("Authorization") != "Bearer "+sessionToken {
					t.Error("authenticated request did not reuse the session")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch step {
				case login:
					_ = json.NewEncoder(w).Encode(map[string]string{"access_token": sessionToken})
				case discovery:
					w.WriteHeader(tc.discoveryStatus)
					if tc.discoveryStatus == http.StatusOK {
						_, _ = io.WriteString(w, `{"serverAuthentication":{"csr":{"actions":{"#generate":"https://`+r.Host+linkedGenerate+`"}}}}`)
					}
				case "POST " + tc.generate:
					if tc.compliance {
						var body map[string]bool
						if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 1 || !body["cacbCompliance"] {
							t.Error("missing or unexpected compliance option")
						}
					} else if body, err := io.ReadAll(r.Body); err != nil || len(body) != 0 {
						t.Error("disabled compliance should send an empty request")
					}
					if tc.reject {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if tc.cancel {
						cancel()
						<-r.Context().Done()
						return
					}
					_, _ = w.Write(csr)
				case logout:
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Error("unexpected CSR operation")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer fake.Close()
			d, err := New(Config{BaseURL: fake.URL, Username: "fixture-user", Password: "fixture-password", HTTPClient: fake.Client(), CABFCompliance: tc.compliance})
			if err != nil {
				t.Fatal(err)
			}
			got, err := d.GenerateCSR(ctx, certpush.CSRRequest{})
			if tc.wantError == "" {
				if err != nil || !bytes.Equal(got, csr) {
					t.Fatalf("expected the exact generated CSR: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) || len(got) != 0 {
				t.Fatalf("expected %q and no usable CSR", tc.wantError)
			}
			if tc.cancel && !errors.Is(err, context.Canceled) {
				t.Error("generation did not preserve context cancellation")
			}
			want := []string{login, discovery}
			if tc.generate != "" {
				want = append(want, "POST "+tc.generate)
			}
			want = append(want, logout)
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(operations, want) {
				t.Errorf("operations = %v, want %v", operations, want)
			}
		})
	}
}

// A response can arrive at the same time as cancellation. The transport
// may return a complete HTTP 200 response rather than a context error; an
// unusable CSR still leaves the mutation outcome unknown and must retain
// the caller's cancellation. A fully valid CSR remains authoritative.
func TestGenerateCSRCanceledWithHTTPReceipt(t *testing.T) {
	const bearer = "fixture-csr-cancel-token"
	const login, discovery, generation, logout = "POST " + tokenPath, "GET " + webserverPath, "POST " + csrGeneratePath, "DELETE " + tokenPath
	csr := mustCSR(t)
	for _, tc := range []struct {
		name, receipt string
		valid         bool
	}{
		{name: "empty", receipt: ""},
		{name: "unrecognized receipt", receipt: `{"unexpected":"fixture-private-response"}`},
		{name: "invalid DER", receipt: "-----BEGIN CERTIFICATE REQUEST-----\nZmFrZQ==\n-----END CERTIFICATE REQUEST-----\n"},
		{name: "valid CSR", receipt: string(csr), valid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			client := &http.Client{Transport: importBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				step := r.Method + " " + r.URL.Path
				calls = append(calls, step)
				if step != login && r.Header.Get("Authorization") != "Bearer "+bearer {
					t.Error("operation did not use the established session")
				}
				switch step {
				case login:
					return fixtureReply(200, `{"access_token":"`+bearer+`"}`, "application/json", -1), nil
				case discovery:
					return fixtureReply(200, "{}", "application/json", -1), nil
				case generation:
					var body map[string]bool
					if r.GetBody != nil || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || !body["cacbCompliance"] {
						t.Error("wrong or replayable generation request")
					}
					cancel()
					return fixtureReply(200, tc.receipt, "", int64(len(tc.receipt))), nil
				case logout:
					if r.Context().Err() != nil {
						t.Error("logout inherited the canceled generation context")
					}
					return fixtureReply(204, "", "", -1), nil
				default:
					t.Error("unexpected fixture operation")
					return fixtureReply(500, "", "", -1), nil
				}
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture-user", Password: "fixture-password", HTTPClient: client, CABFCompliance: true})
			if err != nil {
				t.Fatal(err)
			}
			// An invalid receipt must not leave the prior generation usable.
			d.pending, err = validateCSR(csr, certpush.CSRRequest{}, true)
			if err != nil {
				t.Fatal(err)
			}
			d.pendingNames = []string{host}
			got, err := d.GenerateCSR(ctx, certpush.CSRRequest{})
			if tc.valid {
				if err != nil || !bytes.Equal(got, csr) || d.pending == nil || d.needsValidCSR {
					t.Fatalf("complete valid receipt changed semantics: %v", err)
				}
			} else {
				if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.Canceled) || err == nil || !strings.Contains(err.Error(), "generate CSR") || len(got) != 0 || d.pending != nil || len(d.pendingNames) != 0 || !d.needsValidCSR {
					t.Errorf("invalid receipt lost generation/cancellation disposition: %v", err)
				}
				if err != nil && strings.Contains(err.Error(), "fixture-private-response") {
					t.Fatal("raw receipt leaked")
				}
			}
			if !slices.Equal(calls, []string{login, discovery, generation, logout}) {
				t.Errorf("unexpected request sequence: %v", calls)
			}
		})
	}
}
