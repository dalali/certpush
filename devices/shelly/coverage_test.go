package shelly

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const fixtureDigest = `Digest qop="auth", realm="shelly-example", nonce="fixture-nonce", algorithm=SHA-256`
const fixturePassword = "fixture-shelly-password"
const redactedDetail = "synthetic upstream detail"

func localDevice(t *testing.T, h http.HandlerFunc) *Device {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "trusted.pem")
	body := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{BaseURL: srv.URL, Password: fixturePassword, CAFile: path})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func fixtureRPC(t *testing.T, r *http.Request) string {
	t.Helper()
	var req struct {
		Method string `json:"method"`
	}
	if r.Method != http.MethodPost || r.URL.Path != "/rpc" || json.NewDecoder(r.Body).Decode(&req) != nil {
		t.Error("unexpected fixture request")
	}
	return req.Method
}

// A device can refuse the login even after a supported HTTP challenge;
// that rejection must not transmit certificate or key data.
// https://shelly-api-docs.shelly.cloud/gen2/General/Authentication/
func TestShellyRefusesUploadWithoutDigestLogin(t *testing.T) {
	for _, tc := range []struct {
		name, challenge, want string
		status, requests      int
	}{
		{"wrong password", fixtureDigest, "Digest authentication failed", http.StatusUnauthorized, 2},
		{"unsupported scheme", `Basic realm="fixture"`, "Digest authentication failed", http.StatusUnauthorized, 1},
		{"duplicate nonce", fixtureDigest + `, nonce="another-fixture"`, "Digest authentication failed", http.StatusUnauthorized, 1},
		{"incomplete challenge", `Digest realm="fixture", nonce="fixture-nonce", algorithm=SHA-256`, "Digest authentication failed", http.StatusUnauthorized, 1},
		{"open device", "", "enable Digest authentication", http.StatusOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			d := localDevice(t, func(w http.ResponseWriter, r *http.Request) {
				n := requests.Add(1)
				if fixtureRPC(t, r) != "Shelly.GetStatus" {
					t.Error("a failed login reached an upload or reboot")
				}
				auth := r.Header.Get("Authorization")
				if n == 1 && auth != "" || n == 2 && !strings.HasPrefix(auth, "Digest ") {
					t.Error("unexpected authentication attempt")
				}
				if tc.status == http.StatusOK {
					_, _ = io.WriteString(w, `{"id":1,"result":{}}`)
					return
				}
				w.Header().Set("WWW-Authenticate", tc.challenge)
				http.Error(w, redactedDetail, tc.status)
			})
			leaf, key := testcert.SelfSigned("shelly.example.test")
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), redactedDetail) ||
				strings.Contains(err.Error(), fixturePassword) || requests.Load() != int32(tc.requests) {
				t.Fatal("expected a bounded, sanitized login failure")
			}
		})
	}
}

// The documented certificate upload precedes the key. None of these
// synthetic failures confirms the certificate chunk, so the fake must
// see neither a key upload nor a reboot.
// https://shelly-api-docs.shelly.cloud/gen2/General/CustomHTTPSCertificates/
func TestShellyFailedCertificateChunkStopsInstall(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		status           int
	}{
		{"HTTP refusal", redactedDetail, "returned HTTP 503", http.StatusServiceUnavailable},
		{"wrong reply ID", `{"id":2,"result":{}}`, "invalid RPC response", http.StatusOK},
		{"wrong result shape", `{"id":1,"result":"synthetic upstream detail"}`, "invalid RPC result", http.StatusOK},
		{"wrong chunk length", `{"id":1,"result":{"len":0}}`, "unexpected file length", http.StatusOK},
		{"oversize reply", strings.Repeat(redactedDetail, 3000), "response could not be read", http.StatusOK},
		{"cancelled request", "", "HTTPS request failed", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			releaseReply := make(chan struct{})
			defer close(releaseReply)
			var chunks atomic.Int32
			d := localDevice(t, func(w http.ResponseWriter, r *http.Request) {
				switch fixtureRPC(t, r) {
				case "Shelly.GetStatus":
					if r.Header.Get("Authorization") == "" {
						w.Header().Set("WWW-Authenticate", fixtureDigest)
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = io.WriteString(w, `{"id":1,"result":{}}`)
				case "Shelly.PutHTTPServerCert":
					chunks.Add(1)
					if tc.status == 0 {
						cancel()
						// A cancelled server context isn't a signal to reply:
						// returning can race the transport with an implicit 200.
						// Keep this request unanswered until Install returns.
						<-releaseReply
						return
					}
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
				default:
					t.Error("an unconfirmed certificate chunk reached the key upload or reboot")
					w.WriteHeader(http.StatusInternalServerError)
				}
			})
			leaf, key := testcert.SelfSigned("shelly.example.test")
			err := d.Install(ctx, certpush.Certificate{CertPEM: leaf, ChainPEM: bytesRepeat(leaf, 3), KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), redactedDetail) ||
				strings.Contains(err.Error(), fixturePassword) || chunks.Load() != 1 {
				t.Fatal("expected an unconfirmed chunk to stop the installation without exposing the response")
			}
			if n := strings.Count(err.Error(), "Shelly.PutHTTPServerCert"); n != 1 {
				t.Fatalf("the step is named %d times: %v", n, err)
			}
		})
	}
}

func TestShellyMismatchedPairNeverContactsDevice(t *testing.T) {
	d := localDevice(t, func(http.ResponseWriter, *http.Request) {
		t.Error("mismatched TLS material reached the device")
	})
	leaf, _ := testcert.SelfSigned("shelly.example.test")
	_, wrong := testcert.SelfSigned("shelly.example.test")
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: wrong})
	if err == nil || !strings.Contains(err.Error(), "matching private key") {
		t.Fatal("expected a local certificate/key error")
	}
}

func TestShellyConfigurationFromEnvironment(t *testing.T) {
	t.Setenv("CERTPUSH_SHELLY_URL", "https://shelly.example.test")
	t.Setenv("CERTPUSH_SHELLY_PASSWORD", fixturePassword)
	t.Setenv("CERTPUSH_SHELLY_INSECURE", "")
	t.Setenv("CERTPUSH_SHELLY_CA_FILE", "")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil || d.Name() != "shelly" || d.Address() != "shelly.example.test:443" {
		t.Fatal("environment configuration did not produce an HTTPS verification address")
	}
	t.Setenv("CERTPUSH_SHELLY_INSECURE", "not-a-boolean")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("invalid TLS trust setting was accepted")
	}
	for _, url := range []string{"https://shelly.example.test:65536", "https://shelly.example.test/?extra=true"} {
		bad := c
		bad.BaseURL = url
		if _, err := New(bad); err == nil {
			t.Fatal("invalid appliance URL was accepted")
		}
	}
	c.CAFile = filepath.Join(t.TempDir(), "missing.pem")
	if _, err := New(c); err == nil || !strings.Contains(err.Error(), "cannot read trusted CA file") {
		t.Fatal("missing trust file was not reported")
	}
	if err := os.WriteFile(c.CAFile, []byte("synthetic invalid PEM"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(c); err == nil || !strings.Contains(err.Error(), "invalid trusted CA file") {
		t.Fatal("invalid trust file was not reported")
	}
}
