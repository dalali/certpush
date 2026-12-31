package datapower

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const profile = "web-management"
const pass = "fixture-password"

func fakeConfig(t *testing.T, api *httptest.Server, addr string) Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "api.pem")
	if e := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	return Config{BaseURL: api.URL, Username: "fixture-user", Password: pass, Profile: profile, VerifyAddr: addr, CAFile: p, AllowSaveDefault: true}
}

func TestRotationVerifiesTLSBeforeSaving(t *testing.T) {
	leaf, key := testcert.SelfSigned("gui.example.test")
	other, otherKey := testcert.SelfSigned("gui.example.test")
	pair, e := tls.X509KeyPair(leaf, key)
	if e != nil {
		t.Fatal(e)
	}
	var live atomic.Pointer[tls.Certificate]
	live.Store(&pair)
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	web.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return live.Load(), nil }}
	web.StartTLS()
	defer web.Close()
	var mu sync.Mutex
	files := map[string][]byte{}
	objects := map[string]map[string]string{}
	credentials := "old"
	var swaps, saves int
	keepOldLeaf := false
	saveFails := false
	prop := configBase + "SSLServerProfile/" + profile + "/Idcred"
	// IBM REST examples: config property GET/PUT, create with POST,
	// base64 file creation, synchronous SaveConfig, and named object replies.
	// https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=interface-samples-that-use-rest-management
	// https://www.ibm.com/support/pages/part-3-file-and-directory-management
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		u, p, ok := r.BasicAuth()
		if !ok || u != "fixture-user" || p != pass {
			http.Error(w, pass, http.StatusUnauthorized)
			return
		}
		send := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
		var m map[string]json.RawMessage
		if (r.Method == http.MethodPost || r.Method == http.MethodPut) && json.NewDecoder(r.Body).Decode(&m) != nil {
			t.Error("bad request body")
			w.WriteHeader(400)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET " + guiPath:
			send(payload{"WebGUI": payload{"SSLServerConfigType": "server", "SSLServer": payload{"value": profile}}})
		case "GET " + restPath:
			send(payload{"RestMgmtInterface": payload{"SSLConfigType": "server", "SSLServer": payload{"value": "rest-only"}}})
		case "GET " + prop:
			send(payload{"Idcred": payload{"value": credentials, "href": configBase + "CryptoIdentCred/" + credentials}})
		case "POST " + filePath:
			x := component(m["file"])
			name := text(x["name"])
			b, e := base64.StdEncoding.DecodeString(text(x["content"]))
			if _, exists := files[name]; exists || e != nil || !strings.HasPrefix(name, "cp-") {
				t.Error("wrong private file")
				w.WriteHeader(400)
				return
			}
			files[name] = b
			w.WriteHeader(201)
			send(payload{name: "fixture: made"})
		case "GET " + filePath:
			var list []payload
			for name := range files {
				list = append(list, payload{"name": name})
			}
			send(payload{"filestore": payload{"location": payload{"name": "cert:", "file": list}}})
		case "POST " + configBase + "CryptoCertificate", "POST " + configBase + "CryptoKey", "POST " + configBase + "CryptoIdentCred":
			kind := strings.TrimPrefix(r.URL.Path, configBase)
			x := component(m[kind])
			name := text(x["name"])
			if _, exists := objects[name]; exists || name == "" {
				t.Error("bad crypto object")
				w.WriteHeader(400)
				return
			}
			objects[name] = map[string]string{"kind": kind, "filename": text(x["Filename"]), "key": text(x["Key"]), "cert": text(x["Certificate"])}
			if kind == "CryptoIdentCred" && string(x["CA"]) != "[]" {
				t.Error("unexpected CA list")
			}
			w.WriteHeader(201)
			send(payload{name: "fixture: made"})
		case "PUT " + prop:
			x := component(m["Idcred"])
			id := text(x["value"])
			if len(m) != 1 || len(x) != 1 || id == credentials {
				t.Error("not a clean property-level switch")
				w.WriteHeader(400)
				return
			}
			o := objects[id]
			cb := files[strings.TrimPrefix(objects[o["cert"]]["filename"], "cert:///")]
			kb := files[strings.TrimPrefix(objects[o["key"]]["filename"], "cert:///")]
			updated, e := tls.X509KeyPair(cb, kb)
			if e != nil {
				t.Error("staged material does not match")
				w.WriteHeader(400)
				return
			}
			credentials = id
			swaps++
			if !keepOldLeaf {
				live.Store(&updated)
			}
			send(payload{"changed": true})
		case "POST " + savePath:
			if text(m["SaveConfig"]) != "0" {
				t.Error("unexpected SaveConfig")
			}
			saves++
			if saveFails {
				send(payload{"SaveConfig": "Operation has failed: " + pass})
				return
			}
			send(payload{"SaveConfig": "Operation completed."})
		default:
			if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, filePath+"/") {
				name := strings.TrimPrefix(r.URL.Path, filePath+"/")
				if _, ok := files[name]; !ok {
					t.Error("cleanup touched a file it did not create")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				delete(files, name)
				send(payload{"result": "ok"})
				return
			}
			kind, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, configBase), "/")
			if o := objects[name]; r.Method == http.MethodGet && o != nil && o["kind"] == kind {
				send(payload{kind: payload{"name": name, "Filename": o["filename"], "Key": payload{"value": o["key"]}, "Certificate": payload{"value": o["cert"]}}})
				return
			}
			if r.Method == http.MethodGet && strings.HasPrefix(kind, "Crypto") {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, configBase) {
				if name == credentials || objects[name]["kind"] != kind {
					t.Error("cleanup touched an active or unknown object")
					w.WriteHeader(http.StatusConflict)
					return
				}
				delete(objects, name)
				send(payload{kind: payload{"value": "fixture: gone"}})
				return
			}
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer api.Close()
	d, e := New(fakeConfig(t, api, web.Listener.Addr().String()))
	if e != nil {
		t.Fatal(e)
	}
	if d.Name() != "datapower" || d.Address() != web.Listener.Addr().String() {
		t.Fatal("wrong verification listener")
	}
	for _, pair := range []certpush.Certificate{{CertPEM: leaf, KeyPEM: key}, {CertPEM: other, KeyPEM: otherKey}} {
		if e = d.Install(context.Background(), pair); e != nil {
			t.Fatal(e)
		}
	}
	mu.Lock()
	if swaps != 2 || saves != 2 || len(files) != 4 || len(objects) != 6 {
		t.Error("wrong rotation, save, or retention behavior")
	}
	keepOldLeaf = true
	mu.Unlock()
	d.verifyTimeout = 150 * time.Millisecond
	e = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if e == nil || !strings.Contains(e.Error(), "not verified") {
		t.Fatalf("expected an unverified running certificate, got %v", e)
	}
	mu.Lock()
	if saves != 2 {
		t.Error("unverified certificate was persisted")
	}
	if len(files) != 4 || len(objects) != 6 {
		t.Error("confirmed rollback did not remove only this run's staged resources")
	}
	keepOldLeaf = false
	saveFails = true
	mu.Unlock()
	d.verifyTimeout = 10 * time.Second
	e = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(e, certpush.ErrOutcomeUnknown) || !strings.Contains(e.Error(), "did not confirm") || strings.Contains(e.Error(), pass) {
		t.Fatalf("expected safe SaveConfig failure, got %v", e)
	}
}

func TestPreflight(t *testing.T) {
	leaf, key := testcert.SelfSigned("gui.example.test")
	for _, mode := range []string{"login failure", "api error", "shared profile", "missing REST reference", "empty REST reference", "malformed REST reference", "conflicting REST type", "bad key", "no save opt-in", "bad URL", "untrusted"} {
		t.Run(mode, func(t *testing.T) {
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error("preflight allowed a write")
				}
				switch mode {
				case "login failure":
					http.Error(w, pass, http.StatusUnauthorized)
				case "api error":
					_ = json.NewEncoder(w).Encode(payload{"error": pass})
				case "shared profile", "missing REST reference", "empty REST reference", "malformed REST reference", "conflicting REST type":
					if r.URL.Path == guiPath {
						fmt.Fprintf(w, `{"WebGUI":{"SSLServerConfigType":"server","SSLServer":%q}}`, profile)
					} else {
						switch mode {
						case "shared profile":
							fmt.Fprintf(w, `{"RestMgmtInterface":{"SSLConfigType":"server","SSLServer":%q}}`, profile)
						case "missing REST reference":
							fmt.Fprint(w, `{"RestMgmtInterface":{"SSLConfigType":"server"}}`)
						case "empty REST reference":
							fmt.Fprint(w, `{"RestMgmtInterface":{"SSLConfigType":"server","SSLServer":""}}`)
						case "malformed REST reference":
							fmt.Fprint(w, `{"RestMgmtInterface":{"SSLConfigType":"server","SSLServer":{"value":false}}}`)
						case "conflicting REST type":
							fmt.Fprint(w, `{"RestMgmtInterface":{"SSLConfigType":"server","SSLServerConfigType":"other","SSLServer":"rest-only"}}`)
						}
					}
				default:
					t.Error("unexpected preflight request")
				}
			}))
			defer api.Close()
			cfg := fakeConfig(t, api, "gui.example.test:9090")
			c := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
			switch mode {
			case "bad key":
				c.KeyPEM = nil
			case "no save opt-in":
				cfg.AllowSaveDefault = false
			case "bad URL":
				cfg.BaseURL = "http://gui.example.test"
			case "untrusted":
				cfg.CAFile = ""
			}
			d, e := New(cfg)
			if e == nil {
				e = d.Install(context.Background(), c)
			}
			if e == nil || strings.Contains(e.Error(), pass) {
				t.Fatalf("expected a safe %s error, got %v", mode, e)
			}
		})
	}
}

func TestInvalidBundle(t *testing.T) {
	leaf, _ := testcert.SelfSigned("gui.example.test")
	for _, b := range [][]byte{nil, []byte("not PEM"), append(append([]byte{}, leaf...), leaf...)} {
		if _, _, e := parseChain(b); e == nil {
			t.Error("invalid certificate bundle accepted")
		}
	}
}

func TestConfigFromEnv(t *testing.T) {
	for k, v := range map[string]string{"URL": "https://api.example.test", "USERNAME": "fixture-user", "PASSWORD": pass,
		"CA_FILE": "", "PROFILE": profile, "VERIFY_ADDR": "gui.example.test:9090", "ALLOW_SAVE_DEFAULT": "true"} {
		t.Setenv("CERTPUSH_DATAPOWER_"+k, v)
	}
	c, e := ConfigFromEnv()
	if e != nil {
		t.Fatal(e)
	}
	d, e := New(c)
	if e != nil || d.origin != "https://api.example.test:5554" {
		t.Fatalf("unexpected default API origin: %v", e)
	}
	for _, change := range []func(*Config){
		func(x *Config) { x.BaseURL = "https://api.example.test:99999" },
		func(x *Config) { x.VerifyAddr = "gui.example.test" },
		func(x *Config) { x.Profile = "../elsewhere" },
		func(x *Config) { x.Username = "invalid:user" },
		func(x *Config) { x.CAFile = filepath.Join(t.TempDir(), "missing") },
	} {
		bad := c
		change(&bad)
		if _, e := New(bad); e == nil {
			t.Error("invalid configuration accepted")
		}
	}
}

// Only a listing that can be read in full says that a file isn't there.
func TestStored(t *testing.T) {
	const there, gone, unreadable = "there", "gone", "unreadable"
	for listing, want := range map[string]string{
		`{"name":"cert:"}`:                             gone,
		`{"name":"cert:","file":[]}`:                   gone,
		`{"name":"cert:","file":{"name":"a.pem"}}`:     there,
		`{"name":"cert:","file":{"name":"b.pem"}}`:     gone,
		`{"file":[{"name":"b.pem"},{"name":"a.pem"}]}`: there,
		`{"file":[{"name":"b.pem"},{"name":"c.pem"}]}`: gone,
		`{"file":[{"name":"a.pem"},{"name":"a.pem"}]}`: unreadable,
		`{"file":"a.pem"}`:                             unreadable,
		`{"file":null}`:                                unreadable,
		`{"file":7}`:                                   unreadable,
		`{"file":{}}`:                                  unreadable,
		`{"file":{"name":7}}`:                          unreadable,
		`{"file":["a.pem"]}`:                           unreadable,
		`{"file":[null]}`:                              unreadable,
		`{"file":[{"name":"a.pem"},{"size":1}]}`:       unreadable,
		`"cert:"`:                                      unreadable,
		`null`:                                         unreadable,
	} {
		t.Run(listing, func(t *testing.T) {
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"filestore":{"location":%s}}`, listing)
			}))
			defer api.Close()
			d, err := New(fakeConfig(t, api, "gui.example.test:9090"))
			if err != nil {
				t.Fatal(err)
			}
			found, err := d.stored(context.Background(), "a.pem")
			got := gone
			if err != nil {
				got = unreadable
			} else if found {
				got = there
			}
			if got != want {
				t.Errorf("got %s, want %s (%v)", got, want, err)
			}
			if removed := d.gone(context.Background(), filePath+"/a.pem"); removed != (want == gone) {
				t.Errorf("gone says %t", removed)
			}
		})
	}
}
