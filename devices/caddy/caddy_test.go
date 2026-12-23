package caddy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const fakeTag = "certpush-site"

func deviceFor(t *testing.T, u string, cli *http.Client) *Device {
	t.Helper()
	d, err := New(Config{BaseURL: u, VerifyAddr: "site.example.test:443", Tag: fakeTag, HTTPClient: cli})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func bundle() certpush.Certificate {
	leaf, key := testcert.SelfSigned("site.example.test")
	chain, _ := testcert.SelfSigned("issuer.example.test")
	return certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
}

const firstETag = `"/config/apps/tls 1234567890abcdef"`
const secondETag = `"/config/apps/tls abcdef1234567890"`

func TestInstallAppendsAndRenewsOnlyManagedEntry(t *testing.T) {
	first, renewed := bundle(), bundle()
	var mu sync.Mutex
	foreignCert := pemEntry{Certificate: "unrelated-cert", Key: "unrelated-key", Tags: []string{"managed-elsewhere"}}
	entries := []pemEntry{foreignCert}
	untouched := map[string]any{"load_files": []string{"not-touched"}}
	var writes int
	// Documented GET and conditional POST/PATCH, Caddy /config API:
	// https://caddyserver.com/docs/api#concurrent-config-changes
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		etag := firstETag
		if writes == 1 {
			etag = secondETag
		}
		if r.Method == http.MethodGet && r.URL.Path == tlsPath {
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Type", "application/json")
			untouched["load_pem"] = entries
			_ = json.NewEncoder(w).Encode(map[string]any{"certificates": untouched})
			return
		}
		if r.Header.Get("If-Match") != etag || r.Header.Get("Content-Type") != "application/json" {
			t.Error("missing conditional JSON write")
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		var got pemEntry
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error("cannot decode PEM payload")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch {
		case writes == 0 && r.Method == http.MethodPost && r.URL.Path == pemPath:
			entries = append(entries, got)
		case writes == 1 && r.Method == http.MethodPatch && r.URL.Path == pemPath+"/1":
			entries[1] = got
		default:
			t.Errorf("unexpected mutation: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writes++
	}))
	defer s.Close()
	d := deviceFor(t, s.URL, nil)
	if d.Name() != "caddy" || d.Address() != "site.example.test:443" {
		t.Fatal("verification must use the site's listener, not the Admin API")
	}
	if err := d.Install(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if writes != 1 || entries[1].Certificate != string(first.FullChain()) || entries[1].Key != string(first.KeyPEM) {
		t.Error("first write did not append the leaf, chain and key")
	}
	if writes == 1 {
		entries[1].Tags = append(entries[1].Tags, "site-selector")
	}
	mu.Unlock()
	if err := d.Install(context.Background(), renewed); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if writes != 2 || len(entries) != 2 || !reflect.DeepEqual(entries[0], foreignCert) ||
		!reflect.DeepEqual(entries[1], pemEntry{string(renewed.FullChain()), string(renewed.KeyPEM), []string{fakeTag, "site-selector"}}) {
		t.Error("renewal did not replace only the owned PEM material")
	}
}

func TestInstallCreatesMissingFields(t *testing.T) {
	for name, tc := range map[string]struct {
		config, path string
	}{
		"missing TLS app":      {`null`, tlsPath},
		"missing certificates": {`{"automation":{}}`, certsPath},
		"missing load_pem":     {`{"certificates":{"load_files":[]}}`, pemPath},
	} {
		t.Run(name, func(t *testing.T) {
			var writes atomic.Int32
			cert := bundle()
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == tlsPath {
					w.Header().Set("ETag", firstETag)
					_, _ = io.WriteString(w, tc.config)
					return
				}
				if r.Method != http.MethodPut || r.URL.Path != tc.path || r.Header.Get("If-Match") != firstETag {
					t.Error("expected conditional PUT of the nearest missing field")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				actual, err := io.ReadAll(r.Body)
				entries := []pemEntry{{Certificate: string(cert.FullChain()), Key: string(cert.KeyPEM), Tags: []string{fakeTag}}}
				var shape any = entries
				if tc.path == certsPath || tc.path == tlsPath {
					shape = map[string]any{"load_pem": entries}
				}
				if tc.path == tlsPath {
					shape = map[string]any{"certificates": shape}
				}
				want, _ := json.Marshal(shape)
				if err != nil || string(actual) != string(want) {
					t.Error("wrong shape for the missing field")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				writes.Add(1)
			}))
			defer s.Close()
			if err := deviceFor(t, s.URL, s.Client()).Install(context.Background(), cert); err != nil {
				t.Fatal(err)
			}
			if writes.Load() != 1 {
				t.Error("expected one successful mutation")
			}
		})
	}
}

func TestInstallRejectedOrStaleDoesNotEchoConfig(t *testing.T) {
	for code, want := range map[int]string{http.StatusBadRequest: "HTTP 400", http.StatusPreconditionFailed: "config changed"} {
		t.Run(want, func(t *testing.T) {
			var writes atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.Header().Set("ETag", firstETag)
					_, _ = io.WriteString(w, `{"certificates":{"load_pem":[]}}`)
					return
				}
				writes.Add(1)
				w.WriteHeader(code)
				_, _ = io.WriteString(w, `{"error":"synthetic-private-key-material"}`)
			}))
			defer s.Close()
			err := deviceFor(t, s.URL, nil).Install(context.Background(), bundle())
			if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "synthetic-private-key-material") || writes.Load() != 1 {
				t.Fatal("expected one rejected mutation with a sanitized error")
			}
		})
	}
}

func TestInvalidConfigOrCredentialsNeverWrites(t *testing.T) {
	for name, tc := range map[string]struct{ config, etag string }{
		"missing ETag":        {`{"certificates":{"load_pem":[]}}`, ""},
		"wrong scope":         {`{"certificates":{"load_pem":[]}}`, `"/config/apps/not-tls 1234567890abcdef"`},
		"duplicate tag":       {`{"certificates":{"load_pem":[{"tags":["certpush-site"]},{"tags":["certpush-site"]}]}}`, firstETag},
		"ownership collision": {`{"certificates":{"load_pem":[{"tags":["certpush-site","certpush-other"]}]}}`, firstETag},
		"invalid tags":        {`{"certificates":{"load_pem":[{"tags":"not-an-array"}]}}`, firstETag},
		"invalid config":      {`{"certificates":{"load_pem":123}}`, firstETag},
	} {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Error("must not write against ambiguous config or invalid ETag")
				}
				w.Header().Set("ETag", tc.etag)
				_, _ = io.WriteString(w, tc.config)
			}))
			defer s.Close()
			if err := deviceFor(t, s.URL, nil).Install(context.Background(), bundle()); err == nil {
				t.Fatal("expected refusal")
			}
		})
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid key sent a request")
	}))
	defer s.Close()
	bad := bundle()
	bad.KeyPEM = bundle().KeyPEM
	if err := deviceFor(t, s.URL, nil).Install(context.Background(), bad); err == nil {
		t.Fatal("expected mismatched key refusal")
	}
}

func TestAdminTransport(t *testing.T) {
	for _, u := range []string{"http://localhost:2019", "http://[::1]:2019", "http://127.0.0.1:2019", "https://panel.example.test"} {
		t.Run(u, func(t *testing.T) { deviceFor(t, u, nil) })
	}
	for _, u := range []string{"http://panel.example.test", "http://127.0.0.1.example.test", "ftp://127.0.0.1", "https://panel.example.test/config"} {
		cfg := Config{BaseURL: u, VerifyAddr: "site.example.test:443", Tag: fakeTag}
		if _, err := New(cfg); err == nil {
			t.Errorf("accepted unsupported admin origin %q", u)
		}
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("redirect was followed")
	}))
	defer target.Close()
	t.Setenv("HTTP_PROXY", target.URL)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("ETag", firstETag)
			_, _ = io.WriteString(w, `{"certificates":{"load_pem":[]}}`)
			return
		}
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	if err := deviceFor(t, origin.URL, nil).Install(context.Background(), bundle()); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatal("expected a refused redirect")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_CADDY_URL", "http://localhost:2019")
	t.Setenv("CERTPUSH_CADDY_VERIFY_ADDR", "site.example.test:443")
	t.Setenv("CERTPUSH_CADDY_TAG", fakeTag)
	cfg, err := ConfigFromEnv()
	if err != nil || cfg.Tag != fakeTag || cfg.VerifyAddr != "site.example.test:443" || cfg.BaseURL != "http://localhost:2019" {
		t.Fatal("did not read Caddy environment configuration")
	}
	t.Setenv("CERTPUSH_CADDY_TAG", "")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("managed tag must not default")
	}
}
