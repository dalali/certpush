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
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// The fake follows https://shelly-api-docs.shelly.cloud/gen2/General/Authentication/
// and https://shelly-api-docs.shelly.cloud/gen2/General/CustomHTTPSCertificates/.
func TestInstall(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		reject, redirect, invalidPair bool
	}{
		{name: "first install and renewal"},
		{name: "key upload rejected", reject: true},
		{name: "redirect refused", redirect: true},
		{name: "invalid resulting pair", invalidPair: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cert, key string
			var reboots int
			var targetCalls int
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targetCalls++ }))
			defer target.Close()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				var req struct {
					ID     int
					Method string
					Params struct {
						Data   string
						Append bool
					}
				}
				if err := json.Unmarshal(body, &req); err != nil || r.URL.Path != "/rpc" || r.Method != http.MethodPost {
					t.Error("bad request")
					w.WriteHeader(400)
					return
				}
				auth := r.Header.Get("Authorization")
				if auth == "" {
					if req.Method != "Shelly.GetStatus" {
						t.Error("secret RPC before authentication")
					}
					w.Header().Set("WWW-Authenticate", `Digest qop="auth", realm="shelly-example", nonce="syntheticNonce==", algorithm=SHA-256`)
					w.WriteHeader(401)
					return
				}
				if !strings.Contains(auth, `username="admin"`) || !strings.Contains(auth, `uri="/rpc"`) || !strings.Contains(auth, "algorithm=SHA-256") {
					t.Error("invalid digest fields")
				}
				if tc.redirect && req.Method == "Shelly.PutHTTPServerKey" {
					http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
					return
				}
				result := map[string]any{}
				switch req.Method {
				case "Shelly.GetStatus":
				case "Shelly.PutHTTPServerCert", "Shelly.PutHTTPServerKey":
					dst := &cert
					if req.Method == "Shelly.PutHTTPServerKey" {
						if tc.reject {
							io.WriteString(w, `{"id":1,"error":{"code":-103,"message":"synthetic-key-text"}}`)
							return
						}
						dst = &key
					}
					if req.Params.Data == "" {
						t.Error("requested removal")
					}
					if !req.Params.Append {
						*dst = ""
					}
					*dst += req.Params.Data
					result["len"] = len(*dst)
					result["restart_required"] = !tc.invalidPair && strings.HasSuffix(key, "PRIVATE KEY-----\n")
				case "Shelly.Reboot":
					reboots++
				default:
					t.Errorf("unexpected method %s", req.Method)
				}
				json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "result": result})
			}))
			defer srv.Close()
			caFile := filepath.Join(t.TempDir(), "trusted.pem")
			if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			d, err := New(Config{BaseURL: srv.URL, Password: "synthetic-password", CAFile: caFile})
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				leaf, private := testcert.SelfSigned("shelly.example.test")
				c := certpush.Certificate{CertPEM: leaf, ChainPEM: bytesRepeat(leaf, 3), KeyPEM: private}
				err := d.Install(context.Background(), c)
				if tc.reject || tc.redirect || tc.invalidPair {
					if err == nil || strings.Contains(err.Error(), "synthetic-key-text") || reboots != 0 || targetCalls != 0 {
						t.Fatalf("failed upload result: %v, reboots=%d", err, reboots)
					}
					if cert != string(c.FullChain()) || !strings.Contains(err.Error(), "certificate file was already replaced") ||
						!strings.Contains(err.Error(), "before rebooting") {
						t.Fatal("missing recovery guidance after the certificate file changed")
					}
					return
				}
				if err != nil || cert != string(c.FullChain()) || key != string(private) || reboots != i+1 {
					t.Fatalf("install %d: %v, reboots=%d", i, err, reboots)
				}
			}
		})
	}
}

func bytesRepeat(b []byte, n int) []byte { return []byte(strings.Repeat(string(b), n)) }

func TestRequiresHTTPSAndPassword(t *testing.T) {
	for _, c := range []Config{{BaseURL: "http://shelly.example.test", Password: "example"}, {BaseURL: "https://shelly.example.test"}} {
		if _, err := New(c); err == nil {
			t.Fatal("invalid config accepted")
		}
	}
}

// INSECURE lets the first run reach a device that still serves its own
// self-signed certificate; it can't be combined with a CA file.
func TestInsecureOption(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Digest qop="auth", realm="shelly-example", nonce="n1", algorithm=SHA-256`)
		w.WriteHeader(401)
	}))
	defer srv.Close()
	leaf, key := testcert.SelfSigned("shelly.example.test")
	for _, insecure := range []bool{false, true} {
		d, err := New(Config{BaseURL: srv.URL, Password: "example", Insecure: insecure})
		if err != nil {
			t.Fatal(err)
		}
		err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		if insecure && (err == nil || !strings.Contains(err.Error(), "Digest authentication failed")) {
			t.Fatalf("insecure: want to reach the device, got %v", err)
		}
		if !insecure && (err == nil || !strings.Contains(err.Error(), "HTTPS request failed")) {
			t.Fatalf("secure: want the self-signed certificate refused, got %v", err)
		}
	}
	if _, err := New(Config{BaseURL: srv.URL, Password: "example", Insecure: true, CAFile: "ca.pem"}); err == nil {
		t.Fatal("INSECURE with a CA file accepted")
	}
}
