package vyos

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const testKey = "vyos-test-api-key"

// fakeVyOS answers /retrieve, /configure and /config-file the way the VyOS
// API page documents: multipart form fields data (JSON) and key, and a
// {success, data, error} reply.
type fakeVyOS struct {
	mu       sync.Mutex
	config   map[string]string // path joined with spaces, minus the value -> value
	calls    []string
	saved    int
	reject   string // error text for /configure
	drop     bool   // close the connection on /configure after applying it
	badKey   bool
	echoBack bool // repeat the commands in the error, as a commit error can
}

func (f *fakeVyOS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != http.MethodPost || r.ParseMultipartForm(1<<20) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.calls = append(f.calls, r.URL.Path)
	if r.FormValue("key") != testKey || f.badKey {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"success": false, "error": "Valid API key is required", "data": null}`))
		return
	}
	reply := func(ok bool, data any, e string) {
		var errv any
		if e != "" {
			errv = e
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": ok, "data": data, "error": errv})
	}
	data := r.FormValue("data")
	switch r.URL.Path {
	case "/retrieve":
		reply(true, map[string]any{"api": map[string]any{}}, "")
	case "/configure":
		var cmds []command
		if json.Unmarshal([]byte(data), &cmds) != nil {
			var one command
			if json.Unmarshal([]byte(data), &one) != nil {
				reply(false, nil, "invalid request")
				return
			}
			cmds = []command{one}
		}
		if f.reject != "" {
			msg := f.reject
			if f.echoBack {
				msg += ": " + data
			}
			reply(false, nil, msg)
			return
		}
		for _, c := range cmds {
			if c.Op != "set" || len(c.Path) < 2 {
				reply(false, nil, "unexpected op")
				return
			}
			f.config[strings.Join(c.Path[:len(c.Path)-1], " ")] = c.Path[len(c.Path)-1]
		}
		if f.drop {
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
			return
		}
		reply(true, nil, "")
	case "/config-file":
		if !strings.Contains(data, `"save"`) {
			reply(false, nil, "unexpected op")
			return
		}
		f.saved++
		reply(true, "Saving configuration to '/config/config.boot'...\nDone\n", "")
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func setup(t *testing.T, f *fakeVyOS) *Device {
	t.Helper()
	f.config = map[string]string{}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, APIKey: testKey, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func cert(t *testing.T) (certpush.Certificate, string) {
	leaf, key := testcert.SelfSigned("router.example.test")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	c := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
	// The PKCS #8 body Install sends, to look for it in errors.
	return c, strings.Join(strings.Split(strings.TrimSpace(string(key)), "\n")[1:], "")
}

func TestInstallAndRenew(t *testing.T) {
	f := &fakeVyOS{}
	d := setup(t, f)
	for run := 0; run < 2; run++ {
		c, _ := cert(t)
		if err := d.Install(context.Background(), c); err != nil {
			t.Fatal(err)
		}
		if f.config["service https certificates certificate"] != "certpush" || f.config["service https certificates ca-certificate"] != "certpush-ca" {
			t.Fatalf("HTTPS not pointed at certpush's entries: %v", f.config)
		}
		for _, k := range []string{"pki certificate certpush certificate", "pki certificate certpush private key", "pki ca certpush-ca certificate"} {
			v := f.config[k]
			if v == "" || strings.ContainsAny(v, "\n -") {
				t.Fatalf("%s must be one base64 line, got %q", k, v)
			}
		}
	}
	if f.saved != 2 {
		t.Fatalf("saved %d times, want once per run", f.saved)
	}
	if strings.Join(f.calls[:3], ",") != "/retrieve,/configure,/config-file" {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestNoChainSkipsCA(t *testing.T) {
	f := &fakeVyOS{}
	d := setup(t, f)
	leaf, key := testcert.SelfSigned("router.example.test")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.config["pki ca certpush-ca certificate"]; ok {
		t.Fatal("CA entry set without a chain")
	}
}

func TestTooLongChainRefusedFirst(t *testing.T) {
	f := &fakeVyOS{}
	d := setup(t, f)
	leaf, key := testcert.SelfSigned("router.example.test")
	a, _ := testcert.SelfSigned("A")
	b, _ := testcert.SelfSigned("B")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: append(a, b...), KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "one intermediate") || len(f.calls) != 0 {
		t.Fatalf("got %v after %v", err, f.calls)
	}
}

func TestRejectedChangeIsntEchoed(t *testing.T) {
	f := &fakeVyOS{reject: "Commit failed", echoBack: true}
	d := setup(t, f)
	c, keyBody := cert(t)
	err := d.Install(context.Background(), c)
	if err == nil || strings.Contains(err.Error(), testKey) || strings.Contains(err.Error(), keyBody[:40]) {
		t.Fatalf("got %v", err)
	}
	if f.saved != 0 {
		t.Fatal("saved after a refused change")
	}
	f.echoBack = false
	err = d.Install(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "Commit failed") {
		t.Fatalf("plain reason should be shown, got %v", err)
	}
}

func TestBadKeyStopsBeforePrivateMaterial(t *testing.T) {
	f := &fakeVyOS{badKey: true}
	d := setup(t, f)
	c, _ := cert(t)
	err := d.Install(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "API key was refused") || strings.Contains(err.Error(), testKey) {
		t.Fatalf("got %v", err)
	}
	if len(f.calls) != 1 || f.calls[0] != "/retrieve" {
		t.Fatalf("calls %v", f.calls)
	}
}

// When VyOS restarts its HTTPS server and drops the reply, the change only
// counts once the router serves the new certificate; nothing is sent twice.
func TestDroppedReplyChecksServedCertificate(t *testing.T) {
	f := &fakeVyOS{drop: true}
	d := setup(t, f)
	d.verifyWait = 2 * time.Second
	c, _ := cert(t)
	err := d.Install(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "doesn't serve the new certificate") {
		t.Fatalf("got %v", err)
	}
	n := 0
	for _, p := range f.calls {
		if p == "/configure" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("configure sent %d times", n)
	}
}

func TestNewChecks(t *testing.T) {
	for _, c := range []Config{
		{BaseURL: "http://r.lan", APIKey: "k"},
		{BaseURL: "https://r.lan/api", APIKey: "k"},
		{BaseURL: "https://u:p@r.lan", APIKey: "k"},
		{BaseURL: "https://r.lan"},
		{BaseURL: "https://r.lan", APIKey: "k", Name: "bad name"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	d, err := New(Config{BaseURL: "https://r.lan:8443", APIKey: "k"})
	if err != nil || d.Address() != "r.lan:8443" || d.cfg.Name != "certpush" {
		t.Fatalf("%v %+v", err, d)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_VYOS_URL", "https://r.lan")
	t.Setenv("CERTPUSH_VYOS_API_KEY", "k")
	t.Setenv("CERTPUSH_VYOS_INSECURE", "true")
	c, err := ConfigFromEnv()
	if err != nil || !c.Insecure || c.APIKey != "k" {
		t.Fatalf("%+v %v", c, err)
	}
}
