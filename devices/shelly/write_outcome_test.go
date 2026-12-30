package shelly

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

type outcomeTransport func(*http.Request) (*http.Response, error)

func (f outcomeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func outcomeResponse(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

// Synthetic RPC transport: follow the documented append and length protocol.
// https://shelly-api-docs.shelly.cloud/gen2/General/CustomHTTPSCertificates/
// https://shelly-api-docs.shelly.cloud/gen2/General/Authentication/
func TestShellyMutationOutcome(t *testing.T) {
	leaf, key := testcert.SelfSigned("shelly.example.test")
	c := certpush.Certificate{CertPEM: leaf, ChainPEM: bytesRepeat(leaf, 4), KeyPEM: key}
	const secret = "synthetic-private-response"
	const certMethod, keyMethod, reboot = "Shelly.PutHTTPServerCert", "Shelly.PutHTTPServerKey", "Shelly.Reboot"
	for _, tc := range []struct {
		name, stop, fault                    string
		status, accepted                     int
		unknown, canceled, timedOut, success bool
	}{
		{name: "chunk reset", stop: certMethod, fault: "transport", unknown: true},
		{name: "chunk timeout", stop: certMethod, fault: "timeout", unknown: true, timedOut: true},
		{name: "chunk truncated", stop: certMethod, fault: "truncated", unknown: true},
		{name: "chunk oversized", stop: certMethod, fault: "oversize", unknown: true},
		{name: "chunk gateway", stop: certMethod, status: 502, unknown: true},
		{name: "chunk HTTP timeout", stop: certMethod, status: 408, unknown: true},
		{name: "chunk unexpected success", stop: certMethod, status: 202, unknown: true},
		{name: "chunk redirect", stop: certMethod, status: 307, unknown: true},
		{name: "chunk see other", stop: certMethod, status: 303, unknown: true},
		{name: "chunk refusal", stop: certMethod, status: 403},
		{name: "chunk trust failure", stop: certMethod, fault: "trust"},
		{name: "chunk missing length", stop: certMethod, fault: "missing length", unknown: true},
		{name: "chunk partial length", stop: certMethod, fault: "short length", unknown: true},
		{name: "append partial length", stop: certMethod, accepted: 1, fault: "short length", unknown: true},
		{name: "chunk buffered ambiguous canceled", stop: certMethod, fault: "cancel ambiguous", unknown: true, canceled: true},
		{name: "chunk buffered refusal canceled", stop: certMethod, fault: "cancel refusal"},
		{name: "chunk canceled challenge", stop: certMethod, fault: "cancel challenge"},
		{name: "chunk challenge retry", stop: certMethod, fault: "challenge", success: true},
		{name: "duplicate length", stop: certMethod, fault: "duplicate len", unknown: true},
		{name: "length case alias", stop: certMethod, fault: "alias len", unknown: true},
		{name: "duplicate restart flag", stop: keyMethod, fault: "duplicate restart", unknown: true},
		{name: "restart flag Unicode alias", stop: keyMethod, fault: "alias restart", unknown: true},
		{name: "duplicate response ID", stop: certMethod, fault: "duplicate id", unknown: true},
		{name: "response ID case alias", stop: certMethod, fault: "alias id", unknown: true},
		{name: "duplicate result envelope", stop: certMethod, fault: "duplicate result", unknown: true},
		{name: "result Unicode alias", stop: certMethod, fault: "alias result", unknown: true},
		{name: "duplicate error envelope", stop: certMethod, fault: "duplicate error", unknown: true},
		{name: "error case alias", stop: certMethod, fault: "alias error", unknown: true},
		{name: "duplicate refusal code", stop: keyMethod, fault: "duplicate code", unknown: true},
		{name: "refusal code case alias", stop: keyMethod, fault: "alias code", unknown: true},
		{name: "reboot duplicate result", stop: reboot, fault: "duplicate reboot result", unknown: true},
		{name: "key malformed error", stop: keyMethod, fault: "malformed error", unknown: true},
		{name: "key contradictory result", stop: keyMethod, fault: "contradiction", unknown: true},
		{name: "key refusal", stop: keyMethod, fault: "refusal"},
		{name: "key RPC timeout", stop: keyMethod, fault: "RPC timeout", unknown: true, timedOut: true},
		{name: "key RPC unavailable", stop: keyMethod, fault: "RPC unavailable", unknown: true},
		{name: "key missing restart", stop: keyMethod, fault: "missing restart", unknown: true},
		{name: "key unmatched pair", stop: keyMethod, fault: "pair"},
		{name: "key cancellation", stop: keyMethod, fault: "cancel ambiguous", unknown: true, canceled: true},
		{name: "reboot interrupted", stop: reboot, fault: "transport", unknown: true},
		{name: "reboot malformed", stop: reboot, fault: "bad reboot", unknown: true},
		{name: "reboot canceled", stop: reboot, fault: "cancel ambiguous", unknown: true, canceled: true},
		{name: "reboot refused", stop: reboot, status: 409},
		{name: "success", success: true},
		{name: "success single aliases", fault: "single aliases", success: true},
		{name: "single alias refusal", stop: keyMethod, fault: "alias refusal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d, err := New(Config{BaseURL: "https://shelly.example.test", Password: fixturePassword})
			if err != nil {
				t.Fatal(err)
			}
			d.client.CheckRedirect = nil // mutation must still forbid redirect
			var trace []string
			sizes := map[string]int{}
			faulted := false
			d.client.Transport = outcomeTransport(func(r *http.Request) (*http.Response, error) {
				var req struct {
					Method string
					Params struct {
						Data   string
						Append bool
					}
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Fatal("bad fixture request")
				}
				_ = r.Body.Close()
				trace = append(trace, req.Method)
				if req.Method == "Shelly.GetStatus" {
					if r.Header.Get("Authorization") == "" {
						res := outcomeResponse(401, "")
						res.Header.Set("WWW-Authenticate", fixtureDigest)
						return res, nil
					}
					return outcomeResponse(200, `{"id":1,"result":{}}`), nil
				}
				if r.GetBody != nil {
					t.Error("mutation can be replayed by transport")
				}
				if !strings.HasPrefix(r.Header.Get("Authorization"), "Digest ") {
					t.Fatal("mutation without authentication")
				}
				if tc.fault == "challenge" && faulted && !strings.Contains(r.Header.Get("Authorization"), `nonce="new-fixture-nonce"`) {
					t.Fatal("retry did not use the fresh challenge")
				}
				if req.Method == tc.stop && !faulted && sizes[req.Method] >= tc.accepted*1024 {
					faulted = true
					if tc.status != 0 {
						res := outcomeResponse(tc.status, secret)
						if tc.status == 307 || tc.status == 303 {
							res.Header.Set("Location", "https://other.example.test/rpc")
						}
						return res, nil
					}
					switch tc.fault {
					case "transport":
						return nil, fmt.Errorf("%s: %w", secret, io.ErrUnexpectedEOF)
					case "timeout":
						return nil, fmt.Errorf("%s: %w", secret, context.DeadlineExceeded)
					case "trust":
						return nil, &tls.CertificateVerificationError{Err: errors.New(secret), UnverifiedCertificates: []*x509.Certificate{{DNSNames: []string{secret}}}}
					case "truncated":
						res := outcomeResponse(200, "")
						res.Body = io.NopCloser(io.MultiReader(strings.NewReader(secret), outcomeBrokenReader{}))
						return res, nil
					case "oversize":
						return outcomeResponse(200, strings.Repeat(secret, 4000)), nil
					case "missing length":
						return outcomeResponse(200, `{"id":1,"result":{"restart_required":false}}`), nil
					case "short length":
						return outcomeResponse(200, `{"id":1,"result":{"len":1,"restart_required":false}}`), nil
					case "cancel ambiguous":
						cancel()
						return outcomeResponse(200, secret), nil
					case "cancel refusal":
						cancel()
						return outcomeResponse(200, `{"id":1,"error":{"code":-103}}`), nil
					case "cancel challenge", "challenge":
						res := outcomeResponse(401, "")
						res.Header.Set("WWW-Authenticate", strings.Replace(fixtureDigest, "fixture-nonce", "new-fixture-nonce", 1))
						if tc.fault == "cancel challenge" {
							cancel()
						}
						return res, nil
					case "duplicate len":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"result":{"len":1,"len":%d,"restart_required":false}}`, len(req.Params.Data))), nil
					case "alias len":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"result":{"LEN":1,"len":%d,"restart_required":false}}`, len(req.Params.Data))), nil
					case "duplicate restart":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"result":{"len":%d,"restart_required":false,"restart_required":true}}`, len(req.Params.Data))), nil
					case "alias restart":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"result":{"len":%d,"reſtart_required":false,"restart_required":true}}`, len(req.Params.Data))), nil
					case "duplicate id":
						return outcomeResponse(200, fmt.Sprintf(`{"id":2,"id":1,"result":{"len":%d,"restart_required":false}}`, len(req.Params.Data))), nil
					case "alias id":
						return outcomeResponse(200, fmt.Sprintf(`{"ID":2,"id":1,"result":{"len":%d,"restart_required":false}}`, len(req.Params.Data))), nil
					case "duplicate result":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"result":{"len":1},"result":{"len":%d,"restart_required":false}}`, len(req.Params.Data))), nil
					case "alias result":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"reſult":{"len":1},"result":{"len":%d,"restart_required":false}}`, len(req.Params.Data))), nil
					case "duplicate error":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"error":{"code":-103},"error":null,"result":{"len":%d,"restart_required":false}}`, len(req.Params.Data))), nil
					case "alias error":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"ERROR":{"code":-103},"error":null,"result":{"len":%d,"restart_required":false}}`, len(req.Params.Data))), nil
					case "duplicate code":
						return outcomeResponse(200, `{"id":1,"error":{"code":-104,"code":-103}}`), nil
					case "alias code":
						return outcomeResponse(200, `{"id":1,"error":{"CODE":-104,"code":-103}}`), nil
					case "duplicate reboot result":
						return outcomeResponse(200, `{"id":1,"result":"unconfirmed","result":null}`), nil
					case "malformed error":
						return outcomeResponse(200, `{"id":1,"error":{"message":"synthetic-private-response"}}`), nil
					case "contradiction":
						return outcomeResponse(200, `{"id":1,"error":{"code":-103},"result":{}}`), nil
					case "RPC timeout":
						return outcomeResponse(200, `{"id":1,"error":{"code":-104}}`), nil
					case "RPC unavailable":
						return outcomeResponse(200, `{"id":1,"error":{"code":-114}}`), nil
					case "alias refusal":
						return outcomeResponse(200, `{"ID":1,"ERROR":{"CODE":-103}}`), nil
					case "refusal":
						return outcomeResponse(200, `{"id":1,"error":{"code":-103,"message":"synthetic-private-response"}}`), nil
					case "missing restart":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"result":{"len":%d}}`, len(req.Params.Data))), nil
					case "pair":
						return outcomeResponse(200, fmt.Sprintf(`{"id":1,"result":{"len":%d,"restart_required":false}}`, len(req.Params.Data))), nil
					case "bad reboot":
						return outcomeResponse(200, `{"id":1,"result":"synthetic-private-response"}`), nil
					default:
						t.Fatal("unrecognized fixture fault")
					}
				}
				if req.Method == reboot {
					if tc.fault == "single aliases" {
						return outcomeResponse(200, `{"ID":1,"reſult":null}`), nil
					}
					return outcomeResponse(200, `{"id":1,"result":null}`), nil
				}
				if req.Params.Append != (sizes[req.Method] != 0) || len(req.Params.Data) > 1024 || len(req.Params.Data) == 0 {
					t.Fatal("unexpected chunk sequence")
				}
				sizes[req.Method] += len(req.Params.Data)
				if tc.fault == "single aliases" {
					return outcomeResponse(200, fmt.Sprintf(`{"ID":1,"reſult":{"LEN":%d,"reſtart_required":%t}}`, sizes[req.Method], sizes[keyMethod] == len(key))), nil
				}
				return outcomeResponse(200, fmt.Sprintf(`{"id":1,"result":{"len":%d,"restart_required":%t}}`, sizes[req.Method], sizes[keyMethod] == len(key))), nil
			})
			err = d.Install(ctx, c)
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.Canceled) != tc.canceled || errors.Is(err, context.DeadlineExceeded) != tc.timedOut {
				t.Fatalf("unexpected classification: %v", err)
			}
			if tc.status != 0 {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
					t.Fatal("missing safe status")
				}
			}
			if tc.fault == "trust" {
				var trust *tls.CertificateVerificationError
				if !errors.As(err, &trust) || len(trust.UnverifiedCertificates) != 0 || strings.Contains(trust.Error(), secret) {
					t.Fatal("missing safe trust cause")
				}
			}
			if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), fixturePassword)) {
				t.Fatal("private response or credential escaped")
			}
			if err != nil && tc.stop == keyMethod && !strings.Contains(err.Error(), "certificate file was already replaced") {
				t.Fatal("missing partial-key recovery warning")
			}
			want := []string{"Shelly.GetStatus", "Shelly.GetStatus"}
			certChunks, keyChunks := (len(c.FullChain())+1023)/1024, (len(key)+1023)/1024
			switch {
			case !tc.success && tc.stop == certMethod:
				want = append(want, slices.Repeat([]string{certMethod}, tc.accepted+1)...)
			case !tc.success && tc.stop == keyMethod:
				want = append(want, slices.Repeat([]string{certMethod}, certChunks)...)
				want = append(want, keyMethod)
			default:
				if tc.fault == "challenge" {
					certChunks++
				}
				want = append(want, slices.Repeat([]string{certMethod}, certChunks)...)
				want = append(want, slices.Repeat([]string{keyMethod}, keyChunks)...)
				want = append(want, reboot)
			}
			if !slices.Equal(trace, want) || (tc.stop != "" && !faulted) {
				t.Fatalf("unexpected continuation or replay: got %v, want %v", trace, want)
			}
			if tc.success && (trace[len(trace)-1] != reboot || sizes[certMethod] != len(c.FullChain()) || sizes[keyMethod] != len(key)) {
				t.Fatal("incomplete success")
			}
		})
	}
}

type outcomeBrokenReader struct{}

func (outcomeBrokenReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
