package xcpng

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type fakeXAPI struct {
	mu           sync.Mutex
	log          []string
	leaf, chain  string
	deny, reject bool
	notYet       int    // SERVER_CERTIFICATE_NOT_VALID_YET replies to give first
	rejectWith   string // an error name install_server_certificate replies with
}

const (
	fakePassword = "fixture-password"
	fakeSession  = "OpaqueRef:fake-session"
	fakeHost     = "OpaqueRef:fake-host"
	fakeUUID     = "24f8b593-6f88-4385-bc51-cd3644c442d9"
)

func (f *fakeXAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var q request
	if r.Method != http.MethodPost || r.URL.Path != "/jsonrpc" || json.NewDecoder(r.Body).Decode(&q) != nil || q.JSONRPC != "2.0" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.log = append(f.log, q.Method)
	w.Header().Set("Content-Type", "application/json")
	// https://github.com/vatesfr/xen-orchestra/blob/master/packages/xen-api/transports/json-rpc.mjs
	respond := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": v}) }
	fail := func(code, detail string) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": 1, "message": code, "data": []string{detail}}})
	}
	// https://xapi-project.github.io/new-docs/xen-api/classes/session/index.html
	if q.Method == "session.login_with_password" {
		if f.deny || !reflect.DeepEqual(q.Params, []string{"fixture-admin", fakePassword, "1.0", "certpush"}) {
			fail("SESSION_AUTHENTICATION_FAILED", fakePassword)
			return
		}
		respond(fakeSession)
		return
	}
	if len(q.Params) == 0 || q.Params[0] != fakeSession {
		fail("SESSION_INVALID", fakeSession)
		return
	}
	// https://xapi-project.github.io/new-docs/xen-api/classes/host/index.html
	switch q.Method {
	case "host.get_by_uuid":
		if len(q.Params) != 2 || q.Params[1] != fakeUUID {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		respond(fakeHost)
	case "host.install_server_certificate":
		if f.reject {
			fail("INTERNAL_ERROR", fakeSession+" "+fakePassword)
			return
		}
		if f.rejectWith != "" {
			fail(f.rejectWith, "")
			return
		}
		if f.notYet > 0 {
			f.notYet--
			fail("SERVER_CERTIFICATE_NOT_VALID_YET", "")
			return
		}
		if len(q.Params) != 5 || q.Params[1] != fakeHost {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		leaf, rest := pem.Decode([]byte(q.Params[2]))
		key, _ := pem.Decode([]byte(q.Params[3]))
		if leaf == nil || leaf.Type != "CERTIFICATE" || len(rest) != 0 || key == nil || key.Type != "PRIVATE KEY" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := x509.ParsePKCS8PrivateKey(key.Bytes); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.leaf, f.chain = q.Params[2], q.Params[4]
		respond(nil)
	case "session.logout":
		if len(q.Params) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		respond(nil)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func build(t *testing.T, f *fakeXAPI) *Device {
	t.Helper()
	s := httptest.NewTLSServer(f)
	t.Cleanup(s.Close)
	d, err := New(Config{BaseURL: s.URL, VerifyAddr: "host.example.test:443", Username: "fixture-admin", Password: fakePassword, HostUUID: fakeUUID, HTTPClient: s.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestInstallAndRenew(t *testing.T) {
	f := &fakeXAPI{}
	d := build(t, f)
	if d.Name() != "xcpng" || d.Address() != "host.example.test:443" {
		t.Fatal("wrong name or target")
	}
	chain, _ := testcert.SelfSignedRSA("chain.example.test")
	var want []string
	for range 2 {
		leaf, key := testcert.SelfSignedRSA("host.example.test")
		if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key, ChainPEM: chain}); err != nil {
			t.Fatal(err)
		}
		want = append(want, "session.login_with_password", "host.get_by_uuid", "host.install_server_certificate", "session.logout")
		f.mu.Lock()
		ok := f.leaf == string(leaf) && f.chain == string(chain) && reflect.DeepEqual(f.log, want)
		f.mu.Unlock()
		if !ok {
			t.Fatal("wrong replacement payload or method sequence")
		}
	}
}

func TestFailuresRedacted(t *testing.T) {
	for _, test := range []struct {
		name         string
		deny, reject bool
		want         []string
	}{
		{"login", true, false, []string{"session.login_with_password"}},
		{"install", false, true, []string{"session.login_with_password", "host.get_by_uuid", "host.install_server_certificate", "session.logout"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := &fakeXAPI{deny: test.deny, reject: test.reject}
			d := build(t, f)
			leaf, key := testcert.SelfSignedRSA("host.example.test")
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || strings.Contains(err.Error(), fakePassword) || strings.Contains(err.Error(), fakeSession) {
				t.Fatal("wanted redacted rejection")
			}
			var refusal interface{ DeviceRefused() }
			if errors.As(err, &refusal) != test.reject {
				t.Fatal("only confirmed install refusal should carry marker")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if !reflect.DeepEqual(f.log, test.want) {
				t.Fatalf("wrong sequence: %v", f.log)
			}
		})
	}
}

func TestLoginDoesNotFollowRedirect(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("client followed redirect")
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer target.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	d, err := New(Config{BaseURL: source.URL, Username: "fixture-admin", Password: fakePassword, HostUUID: fakeUUID, HTTPClient: source.Client()})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSignedRSA("host.example.test")
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatal("wanted redirect rejection")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_XCPNG_URL", "https://coordinator.example.test")
	t.Setenv("CERTPUSH_XCPNG_USERNAME", "fixture-admin")
	t.Setenv("CERTPUSH_XCPNG_PASSWORD", fakePassword)
	t.Setenv("CERTPUSH_XCPNG_HOST_UUID", fakeUUID)
	t.Setenv("CERTPUSH_XCPNG_VERIFY_ADDR", "host.example.test:8443")
	t.Setenv("CERTPUSH_XCPNG_INSECURE", "true")
	cfg, err := ConfigFromEnv()
	if err != nil || cfg.HostUUID != fakeUUID || cfg.Password != fakePassword || !cfg.Insecure {
		t.Fatal("wrong environment config")
	}
	d, err := New(cfg)
	if err != nil || d.Address() != "host.example.test:8443" {
		t.Fatal("wrong environment device")
	}
}

// XAPI's error name reaches the user (it says what to fix); its
// parameters, which can hold the password or the session, never do.
func TestErrorNameShown(t *testing.T) {
	d := build(t, &fakeXAPI{deny: true})
	leaf, key := testcert.SelfSignedRSA("host.example.test")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "SESSION_AUTHENTICATION_FAILED") || strings.Contains(err.Error(), fakePassword) {
		t.Fatalf("got %v", err)
	}
}

// An error name certpush doesn't know is not repeated, even when it looks
// like one: the device chooses it.
func TestUnknownErrorNameHidden(t *testing.T) {
	const secretShaped = "AKIAFIXTURESECRET1234"
	f := &fakeXAPI{rejectWith: secretShaped}
	d := build(t, f)
	leaf, key := testcert.SelfSignedRSA("host.example.test")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || strings.Contains(err.Error(), secretShaped) || !strings.Contains(err.Error(), "XAPI rejected the request") {
		t.Fatalf("got %v", err)
	}
	if n := strings.Count(err.Error(), "host.install_server_certificate"); n != 1 {
		t.Fatalf("the step is named %d times: %v", n, err)
	}
}

// freshCert is issued now, with no backdating, as Pebble issues them.
func freshCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	return certAt(t, time.Now())
}

// certAt is an RSA certificate valid from notBefore.
func certAt(t *testing.T, notBefore time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "host.example.test"},
		DNSNames: []string{"host.example.test"}, NotBefore: notBefore, NotAfter: notBefore.Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

func fastNotValidYetWait(t *testing.T) {
	old := notValidYetWait
	notValidYetWait = 10 * time.Millisecond
	t.Cleanup(func() { notValidYetWait = old })
}

func installCalls(log []string) int {
	n := 0
	for _, m := range log {
		if m == "host.install_server_certificate" {
			n++
		}
	}
	return n
}

// Seen on XCP-ng 8.3 in CI: a certificate issued that second, with a host
// clock a moment behind, is refused as not valid yet. XAPI changed nothing,
// so certpush waits and tries once more.
func TestNotValidYetRetriedOnce(t *testing.T) {
	fastNotValidYetWait(t)
	f := &fakeXAPI{notYet: 1}
	d := build(t, f)
	leaf, key := freshCert(t)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if n := installCalls(f.log); n != 2 || f.leaf != string(leaf) {
		t.Fatalf("install calls %d, leaf installed %v", n, f.leaf == string(leaf))
	}
}

func TestNotValidYetTwiceIsAnError(t *testing.T) {
	fastNotValidYetWait(t)
	f := &fakeXAPI{notYet: 2}
	d := build(t, f)
	leaf, key := freshCert(t)
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	var refusal interface{ DeviceRefused() }
	if err == nil || !strings.Contains(err.Error(), "SERVER_CERTIFICATE_NOT_VALID_YET") || !errors.As(err, &refusal) || installCalls(f.log) != 2 {
		t.Fatalf("got %v after %d install calls", err, installCalls(f.log))
	}
}

// An older certificate refused as not valid yet points at a wrong host
// clock, which waiting won't fix: no retry.
func TestNotValidYetOldCertNotRetried(t *testing.T) {
	fastNotValidYetWait(t)
	f := &fakeXAPI{notYet: 1}
	d := build(t, f)
	leaf, key := testcert.SelfSignedRSA("host.example.test") // issued an hour ago
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || installCalls(f.log) != 1 {
		t.Fatalf("got %v after %d install calls", err, installCalls(f.log))
	}
}

// XCP-ng 8.3 refused ECDSA in CI (SERVER_CERTIFICATE_KEY_ALGORITHM_NOT_SUPPORTED),
// so an ECDSA certificate is refused before any call.
func TestECDSARefusedBeforeLogin(t *testing.T) {
	f := &fakeXAPI{}
	d := build(t, f)
	leaf, key := testcert.SelfSigned("host.example.test")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "RSA keys only") || len(f.log) != 0 {
		t.Fatalf("got %v with calls %v", err, f.log)
	}
}

// A certificate dated in the future isn't brand new: a wrong clock, which
// waiting won't fix, so no retry.
func TestNotValidYetFutureCertNotRetried(t *testing.T) {
	fastNotValidYetWait(t)
	f := &fakeXAPI{notYet: 1}
	d := build(t, f)
	leaf, key := certAt(t, time.Now().Add(24*time.Hour))
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || installCalls(f.log) != 1 {
		t.Fatalf("got %v after %d install calls", err, installCalls(f.log))
	}
}
