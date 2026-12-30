package fritzbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

// AVM's MD5 example ("1234567z" and "äbc") and a PBKDF2 challenge, with
// answers worked out independently with Python's hashlib.
func TestResponse(t *testing.T) {
	for _, c := range []struct{ challenge, password, want string }{
		{"1234567z", "äbc", "1234567z-9e224a41eeefa284df7bb0f26c2913e2"},
		{"abc", "€x", "abc-57a318fb936c37e2d52b191650240369"},
		{"2$10000$5A1711$2000$5A1722", "1example!", "5A1722$1798a1672bca7c6463d6b245f82b53703b0f50813401b03e4045a5861e689adb"},
	} {
		got, err := response(c.challenge, c.password)
		if err != nil || got != c.want {
			t.Errorf("response(%q) = %q, %v; want %q", c.challenge, got, err, c.want)
		}
	}
	for _, bad := range []string{"2$x$5A$1$5A", "2$1$zz$1$5A", "2$1$5A$1"} {
		if _, err := response(bad, "pw"); err == nil {
			t.Errorf("want an error for %q", bad)
		}
	}
}

type fakeBox struct {
	upload   string
	loggedIn bool
	logout   bool
	refuse   bool
	legacy   bool
	onUpload func(http.ResponseWriter, *http.Request)
	uploads  int
}

const challenge = "2$1000$5A1711$200$5A1722"

func fake(t *testing.T, f *fakeBox) *httptest.Server {
	loginChallenge := challenge
	want, _ := response(loginChallenge, "pw")
	if f.legacy {
		// AVM Session ID technical note: an unversioned challenge uses
		// legacy MD5. Use its independent synthetic example response.
		loginChallenge = "1234567z"
		want = "1234567z-9e224a41eeefa284df7bb0f26c2913e2"
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login_sid.lua":
			if r.URL.Query().Get("version") != "2" {
				t.Errorf("login without version=2")
			}
			sid := "0000000000000000"
			block := 0
			if r.Method == http.MethodPost {
				_ = r.ParseForm()
				switch {
				case r.PostForm.Get("logout") == "1":
					f.logout = r.PostForm.Get("sid") == "a1b2c3d4e5f60718"
				case r.PostForm.Get("username") == "admin" && r.PostForm.Get("response") == want:
					sid = "a1b2c3d4e5f60718"
					f.loggedIn = true
				default:
					block = 8
				}
			}
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><SessionInfo><SID>`+sid+`</SID><Challenge>`+loginChallenge+
				`</Challenge><BlockTime>`+map[bool]string{true: "8", false: "0"}[block > 0]+`</BlockTime><Rights></Rights><Users><User last="1">admin</User></Users></SessionInfo>`)
		case "/cgi-bin/firmwarecfg":
			mr, err := r.MultipartReader()
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for {
				p, err := mr.NextPart()
				if err != nil {
					break
				}
				b, _ := io.ReadAll(p)
				names = append(names, p.FormName())
				switch p.FormName() {
				case "sid":
					if string(b) != "a1b2c3d4e5f60718" {
						w.WriteHeader(403)
						return
					}
				case "BoxCertImportFile":
					if p.FileName() == "" {
						t.Errorf("file part without a file name")
					}
					f.upload = string(b)
				}
			}
			if strings.Join(names, ",") != "sid,BoxCertImportFile" {
				t.Errorf("parts = %v", names)
			}
			f.uploads++
			if f.onUpload != nil {
				f.onUpload(w, r)
				return
			}
			if f.refuse {
				_, _ = io.WriteString(w, `<html><body><p class="ErrorMsg">fake: certificate refused</p></body></html>`)
				return
			}
			_, _ = io.WriteString(w, `<html><body>fake: certificate taken</body></html>`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

var rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)

func rsaCert() certpush.Certificate {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fritz.example.com"},
		DNSNames: []string{"fritz.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	return certpush.Certificate{
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		ChainPEM: []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"),
		KeyPEM:   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}),
	}
}

func TestInstall(t *testing.T) {
	f := &fakeBox{}
	srv := fake(t, f)
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	c := rsaCert()
	if err := d.Install(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if !f.loggedIn || !f.logout {
		t.Fatalf("login %v logout %v", f.loggedIn, f.logout)
	}
	keyAt := strings.Index(f.upload, "PRIVATE KEY")
	certAt := strings.Index(f.upload, "BEGIN CERTIFICATE")
	if keyAt < 0 || certAt < 0 || keyAt > certAt || !strings.Contains(f.upload, string(c.FullChain())) {
		t.Fatalf("upload must hold the key, then the chain:\n%s", f.upload)
	}
}

func TestLegacyChallengeStillUsesAuthenticatedMultipartImport(t *testing.T) {
	f := &fakeBox{legacy: true}
	srv := fake(t, f)
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "äbc", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c := rsaCert()
	if err := d.Install(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if !f.loggedIn || !f.logout || !strings.Contains(f.upload, string(c.FullChain())) {
		t.Fatal("legacy login should upload via the SID and close the session")
	}
}

func TestInstallRefused(t *testing.T) {
	f := &fakeBox{refuse: true}
	srv := fake(t, f)
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Insecure: true})
	err := d.Install(context.Background(), rsaCert())
	if err == nil || !strings.Contains(err.Error(), "refused the certificate") || strings.Contains(err.Error(), "fake: certificate refused") {
		t.Fatalf("want the refusal without the box's message, got %v", err)
	}
	if !f.loggedIn || !f.logout {
		t.Fatal("the rejected multipart import must still close its session")
	}
}

func TestWrongPassword(t *testing.T) {
	srv := fake(t, &fakeBox{})
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "wrong", Insecure: true})
	err := d.Install(context.Background(), rsaCert())
	if err == nil || !strings.Contains(err.Error(), "8 seconds") {
		t.Fatalf("want the block time, got %v", err)
	}
}

func TestECDSARefusedBeforeLogin(t *testing.T) {
	f := &fakeBox{}
	srv := fake(t, f)
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Insecure: true})
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	c := rsaCert()
	c.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	err := d.Install(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "RSA keys only") || f.loggedIn {
		t.Fatalf("want an RSA-only error without signing in, got %v", err)
	}
}

func TestConfig(t *testing.T) {
	if _, err := New(Config{BaseURL: "https://fritz.box"}); err == nil {
		t.Fatal("want an error without a password")
	}
	d, _ := New(Config{BaseURL: "https://fritz.box:8443", Password: "pw"})
	if d.Address() != "fritz.box:443" {
		t.Fatalf("address %s", d.Address())
	}
	t.Setenv("CERTPUSH_FRITZBOX_URL", "https://fritz.box")
	t.Setenv("CERTPUSH_FRITZBOX_PASSWORD", "pw")
	if c, err := ConfigFromEnv(); err != nil || c.Username != "" {
		t.Fatalf("%+v %v", c, err)
	}
}

// The default address keeps an IPv6 address in brackets.
func TestAddressIPv6(t *testing.T) {
	for base, want := range map[string]string{
		"https://[fd00::1]":      "[fd00::1]:443",
		"https://[fd00::1]:8443": "[fd00::1]:443",
		"https://fritz.box":      "fritz.box:443",
	} {
		d, err := New(Config{BaseURL: base, Password: "pw"})
		if err != nil {
			t.Fatal(err)
		}
		if got := d.Address(); got != want {
			t.Errorf("%s: %s, want %s", base, got, want)
		}
	}
}

func TestInstallInterruptedImport(t *testing.T) {
	for _, tc := range []struct {
		name    string
		act     func(http.ResponseWriter, context.CancelFunc)
		unknown bool
		cancel  bool
	}{
		{name: "restart disconnect", unknown: true, act: func(w http.ResponseWriter, _ context.CancelFunc) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}},
		{name: "partial success response", unknown: true, act: func(w http.ResponseWriter, _ context.CancelFunc) {
			w.Header().Set("Content-Length", "1024")
			_, _ = io.WriteString(w, "synthetic response")
		}},
		{name: "canceled after submission", unknown: true, cancel: true, act: func(w http.ResponseWriter, cancel context.CancelFunc) {
			cancel()
		}},
		{name: "server error without confirmation", unknown: true, act: func(w http.ResponseWriter, _ context.CancelFunc) { w.WriteHeader(http.StatusInternalServerError) }},
		{name: "redirect not replayed", act: func(w http.ResponseWriter, _ context.CancelFunc) {
			w.Header().Set("Location", "/cgi-bin/firmwarecfg")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := &fakeBox{onUpload: func(w http.ResponseWriter, r *http.Request) {
				tc.act(w, cancel)
				if tc.cancel {
					// Don't return an implicit HTTP 200 while the client
					// is still processing the cancellation.
					select {
					case <-r.Context().Done():
					case <-time.After(5 * time.Second):
						t.Error("client did not cancel the upload request")
					}
				}
			}}
			srv := fake(t, f)
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, rsaCert())
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(err, context.Canceled) != tc.cancel || f.uploads != 1 {
				t.Fatalf("unexpected outcome %v, upload count %d", err, f.uploads)
			}
		})
	}
}
