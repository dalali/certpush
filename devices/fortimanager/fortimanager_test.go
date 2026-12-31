package fortimanager

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const token = "fixture-token"

func fixtureCfg(t *testing.T, s *httptest.Server) Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fmg-ca.pem")
	if e := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	return Config{BaseURL: s.URL, Token: token, CAFile: p, AllowLeafOnly: true}
}

type input struct {
	ID     int
	Method string
	Params []struct {
		URL    string
		Data   fields
		Fields []string
	}
}

func TestStageAndSwitch(t *testing.T) {
	a, ak := testcert.SelfSigned("fmg.example.test")
	b, bk := testcert.SelfSigned("fmg.example.test")
	var mu sync.Mutex
	var bound string
	staged := make(map[string]fields)
	var calls []string
	// Vendor resource names, bearer/auth and explicit result status:
	// https://github.com/fortinet-ansible-dev/ansible-galaxy-fortimanager-collection/blob/main/plugins/modules/fmgr_system_certificate_local.py
	// https://github.com/fortinet-ansible-dev/ansible-galaxy-fortimanager-collection/blob/main/plugins/modules/fmgr_system_admin_setting.py
	// https://community.fortinet.com/fortimanager-27/technical-tip-using-fortimanager-fortianalyzer-api-113174
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != "POST" || r.URL.Path != "/jsonrpc" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("unexpected transport or auth")
			w.WriteHeader(401)
			return
		}
		var in input
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Params) != 1 {
			t.Error("invalid RPC envelope")
			w.WriteHeader(400)
			return
		}
		p := in.Params[0]
		calls = append(calls, in.Method)
		switch in.Method {
		case "add":
			name := p.Data["name"]
			if in.ID != 1 || p.URL != localPath || !strings.HasPrefix(name, "certpush-") || len(p.Data) != 3 || name == bound || staged[name] != nil {
				t.Error("bad or overwriting certificate stage")
			}
			if _, e := tls.X509KeyPair([]byte(p.Data["certificate"]), []byte(p.Data["private-key"])); e != nil {
				t.Error("invalid or mismatched PEM material")
			}
			staged[name] = p.Data
		case "set":
			name := p.Data["admin_server_cert"]
			if in.ID != 2 || p.URL != adminPath || len(p.Data) != 1 || staged[name] == nil {
				t.Error("bad singleton mutation")
			}
			bound = name
		default:
			t.Error("unexpected RPC method")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": in.ID, "result": []any{map[string]any{"url": p.URL, "status": map[string]any{"code": 0, "message": "OK"}}}})
	}))
	defer s.Close()
	d, e := New(fixtureCfg(t, s))
	if e != nil {
		t.Fatal(e)
	}
	if d.Name() != "fortimanager" || d.Address() != s.Listener.Addr().String() {
		t.Fatal("wrong listener")
	}
	for _, c := range []certpush.Certificate{{CertPEM: a, KeyPEM: ak}, {CertPEM: b, KeyPEM: bk}} {
		if e = d.Install(context.Background(), c); e != nil {
			t.Fatal(e)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(staged) != 2 || !bytes.Equal([]byte(staged[bound]["certificate"]), b) || strings.Join(calls, ",") != "add,set,add,set" {
		t.Fatal("first install/renewal did not stage and select independent aliases")
	}
}

func TestRPCFailuresStopAndRedact(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	for _, tc := range []struct{ mode, want string }{
		{"auth", "HTTP 401"}, {"reject", "RPC -3"}, {"missing status", "not confirmed"}, {"wrong URL", "not confirmed"},
		{"redirect", "HTTP 307"}, {"untrusted", "outcome unknown"}, {"bad chain", "issuer PEM"}, {"refuse by default", "ALLOW_LEAF_ONLY"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var in input
				_ = json.NewDecoder(r.Body).Decode(&in)
				if in.Method != "add" || r.URL.Path != "/jsonrpc" {
					t.Error("unexpected request after refusal")
				}
				switch tc.mode {
				case "auth":
					http.Error(w, token, http.StatusUnauthorized)
				case "reject":
					_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "result": []any{map[string]any{"url": localPath, "status": map[string]any{"code": -3, "message": token}}}})
				case "missing status":
					_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "result": []any{map[string]any{"url": localPath}}})
				case "wrong URL":
					_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "result": []any{map[string]any{"url": adminPath, "status": map[string]any{"code": 0}}}})
				case "redirect":
					http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
				default:
					t.Error("preflight must not contact this HTTPS handler")
				}
			}))
			defer s.Close()
			cfg := fixtureCfg(t, s)
			c := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
			if tc.mode == "untrusted" {
				cfg.CAFile = ""
			}
			if tc.mode == "refuse by default" {
				cfg.AllowLeafOnly = false
			}
			if tc.mode == "bad chain" {
				c.ChainPEM = []byte("invalid PEM")
			}
			d, e := New(cfg)
			if e == nil {
				e = d.Install(context.Background(), c)
			}
			if e == nil || !strings.Contains(e.Error(), tc.want) || strings.Contains(e.Error(), token) || errors.Is(e, certpush.ErrOutcomeUnknown) != (tc.mode == "reject" || tc.mode == "missing status" || tc.mode == "wrong URL" || tc.mode == "untrusted" || tc.mode == "redirect") {
				t.Fatalf("wanted sanitized %s failure, got %v", tc.mode, e)
			}
		})
	}
}

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type truncatedStageReply struct{}

func (truncatedStageReply) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (truncatedStageReply) Close() error             { return nil }

func TestStageTransportFailureKeepsSafeCause(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	for _, tc := range []struct {
		name      string
		err       error
		want      string
		truncated bool
	}{
		{"cancelled", context.Canceled, "cancelled", false},
		{"timeout", context.DeadlineExceeded, "timed out", false},
		{"opaque", errors.New("synthetic-private-detail"), "network error", false},
		{"incomplete response", io.ErrUnexpectedEOF, "the connection dropped", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(Config{BaseURL: "https://fmg.example.test", Token: token, AllowLeafOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			d.client.Transport = testTransport(func(*http.Request) (*http.Response, error) {
				calls++
				if tc.truncated {
					return &http.Response{StatusCode: http.StatusOK, Body: truncatedStageReply{}}, nil
				}
				return nil, tc.err
			})
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if calls != 1 || (errors.Is(err, tc.err) != (tc.name != "opaque")) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "stage certificate: publication outcome unknown") ||
				!strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "synthetic-private-detail") ||
				strings.Contains(err.Error(), "fmg.example.test") {
				t.Fatalf("wanted one request and a safely wrapped stage failure, got %d request(s): %v", calls, err)
			}
		})
	}
}

func TestCleanupAfterRefusedSwitch(t *testing.T) {
	leaf, key := testcert.SelfSigned("fmg.example.test")
	for _, tc := range []struct {
		name, want, calls string
		code              int
	}{
		{"invalid data", "RPC -10", "add,set,get,delete", -10},
		{"permission denied", "RPC -11", "add,set,get,delete", -11},
		{"unknown refusal", "RPC -99", "add,set", -99},
		{"missing switch status", "not confirmed", "add,set", 0},
		{"current alias equals stage", "contradicted by active alias", "add,set,get", -10},
		{"missing active alias", "cleanup not confirmed", "add,set,get", -10},
		{"cleanup refused", "cleanup not confirmed", "add,set,get,delete", -10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var stage string
			var methods []string
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				var in input
				if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Params) != 1 {
					t.Error("invalid RPC request")
					return
				}
				p := in.Params[0]
				methods = append(methods, in.Method)
				code := 0
				res := map[string]any{"url": p.URL}
				switch in.Method {
				case "add":
					stage = p.Data["name"]
					if p.URL != localPath || !strings.HasPrefix(stage, "certpush-") {
						t.Error("wrong stage")
					}
				case "set":
					if p.URL != adminPath || p.Data["admin_server_cert"] != stage {
						t.Error("wrong binding request")
					}
					code = tc.code
				case "get":
					if p.URL != adminPath || strings.Join(p.Fields, ",") != "admin_server_cert" {
						t.Error("readback did not select only the binding")
					}
					alias := "fixture-old"
					if tc.name == "current alias equals stage" {
						alias = strings.ToUpper(stage)
					}
					if tc.name != "missing active alias" {
						res["data"] = fields{"admin_server_cert": alias}
					}
				case "delete":
					if p.URL != localPath+"/"+stage || len(p.Data) != 0 {
						t.Error("delete was not scoped to the stage only")
					}
					if tc.name == "cleanup refused" {
						code = -11
					}
				default:
					t.Error("unexpected method")
				}
				if in.Method != "set" || code != 0 {
					res["status"] = map[string]any{"code": code, "message": token}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"id": in.ID, "result": []any{res}})
			}))
			defer s.Close()
			d, err := New(fixtureCfg(t, s))
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), token) || errors.Is(err, certpush.ErrOutcomeUnknown) != (tc.code == -99 || tc.code == 0 || tc.name == "current alias equals stage") {
				t.Fatalf("unexpected error: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if strings.Join(methods, ",") != tc.calls {
				t.Fatalf("unexpected RPC sequence: %v", methods)
			}
		})
	}
}

func TestEnvironment(t *testing.T) {
	for k, v := range map[string]string{"URL": "https://fmg.example.test", "TOKEN": token, "ALLOW_LEAF_ONLY": "true", "CA_FILE": ""} {
		t.Setenv("CERTPUSH_FORTIMANAGER_"+k, v)
	}
	cfg, e := ConfigFromEnv()
	if e != nil {
		t.Fatal(e)
	}
	d, e := New(cfg)
	if e != nil || d.Address() != "fmg.example.test:443" {
		t.Fatalf("bad default origin: %v", e)
	}
	for _, fn := range []func(*Config){
		func(c *Config) { c.BaseURL = "http://fmg.example.test" },
		func(c *Config) { c.BaseURL = "https://fmg.example.test:99999" },
		func(c *Config) { c.Token = "" },
		func(c *Config) { c.Token = "a\nb" },
		func(c *Config) { c.CAFile = filepath.Join(t.TempDir(), "absent") },
	} {
		x := cfg
		fn(&x)
		if _, e := New(x); e == nil {
			t.Error("invalid config accepted")
		}
	}
}
