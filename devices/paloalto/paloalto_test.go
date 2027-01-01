package paloalto

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type fakeFW struct {
	uploaded, pass string
	ops            []string
	jobPolls       int
	neverFinish    bool // the commit job stays ACT
	failCommit     bool
}

// newFake answers like PAN-OS: model is what type=version reports
// ("PA-VM" on a firewall, "Panorama" or "M-200" on Panorama).
func newFake(t *testing.T, model string) (*httptest.Server, *fakeFW) {
	f := &fakeFW{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-PAN-KEY") != "k" {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `<response status="error"><msg><line>fake: key refused</line></msg></response>`)
			return
		}
		q := r.URL.Query()
		if q.Get("type") == "import" {
			file, _, _ := r.FormFile("file")
			b, _ := io.ReadAll(file)
			f.uploaded, f.pass = string(b), q.Get("passphrase")
			f.ops = append(f.ops, "import "+q.Get("category")+" "+q.Get("certificate-name"))
			_, _ = io.WriteString(w, `<response status="success"><msg><line>fake: imported</line></msg></response>`)
			return
		}
		_ = r.ParseForm()
		switch r.PostForm.Get("type") {
		case "version":
			_, _ = io.WriteString(w, `<response status="success"><result><sw-version>11.1.2</sw-version><multi-vsys>off</multi-vsys><model>`+model+`</model><serial>0001</serial></result></response>`)
		case "config":
			f.ops = append(f.ops, "set "+r.PostForm.Get("xpath")+" "+r.PostForm.Get("element"))
			_, _ = io.WriteString(w, `<response status="success" code="20"><msg>fake: set</msg></response>`)
		case "commit":
			f.ops = append(f.ops, "commit "+r.PostForm.Get("cmd"))
			_, _ = io.WriteString(w, `<response status="success" code="19"><result><msg><line>fake: commit job 17</line></msg><job>17</job></result></response>`)
		case "op":
			// Palo Alto Networks XML API "Commit": poll with show jobs id.
			if r.PostForm.Get("cmd") != "<show><jobs><id>17</id></jobs></show>" {
				t.Error("PAN-OS poll did not use the enqueued job ID")
			}
			f.jobPolls++
			st, result := "ACT", "OK"
			if f.jobPolls > 1 && !f.neverFinish {
				st = "FIN"
				if f.failCommit {
					result = "FAIL"
				}
			}
			_, _ = io.WriteString(w, `<response status="success"><result><job><tenq>2027/01/01 00:00:00</tenq><id>17</id><user>certpush</user><type>Commit</type><status>`+st+`</status><result>`+result+`</result></job></result></response>`)
		default:
			_, _ = io.WriteString(w, `<response status="error" code="400"><msg><line>fake: unknown type</line></msg></response>`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, f
}

func TestImportSetProfileCommit(t *testing.T) {
	srv, f := newFake(t, "PA-VM")
	leaf, key := testcert.SelfSigned("fw01.example.com")
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", TLSProfile: "mgmt-tls", Commit: true, FullCommit: true, Insecure: true, pollEvery: time.Millisecond})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	want := "import keypair certpush|set /config/shared/ssl-tls-service-profile/entry[@name='mgmt-tls'] <certificate>certpush</certificate>|commit <commit></commit>"
	if strings.Join(f.ops, "|") != want {
		t.Fatalf("ops %v", f.ops)
	}
	// The uploaded key must be encrypted, and decrypt with the passphrase sent.
	uploaded, pass, jobPolls := f.uploaded, f.pass, f.jobPolls
	if strings.Count(uploaded, "-----BEGIN CERTIFICATE-----") != 1 || !strings.Contains(uploaded, string(leaf)) {
		t.Fatal("leaf-only import did not contain exactly the requested certificate")
	}
	rest := []byte(uploaded)
	var found bool
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "EC PRIVATE KEY" {
			found = true
			//lint:ignore SA1019 Assert the existing PAN-OS legacy import format.
			if !x509.IsEncryptedPEMBlock(b) {
				t.Fatal("key not encrypted")
			}
			//lint:ignore SA1019 Verify the existing PAN-OS format using only a synthetic fixture key.
			der, err := x509.DecryptPEMBlock(b, []byte(pass))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x509.ParseECPrivateKey(der); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !found || jobPolls != 2 {
		t.Fatalf("key found %v polls %d", found, jobPolls)
	}
}

func TestEncryptPKCS8RSA(t *testing.T) {
	// PKCS#8 keys (what lego writes for RSA) are converted to PKCS#1.
	_, ecKey := testcert.SelfSigned("x")
	b, _ := pem.Decode(ecKey)
	k, _ := x509.ParseECPrivateKey(b.Bytes)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	out, err := encryptKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), "p")
	if err != nil || !strings.Contains(string(out), "EC PRIVATE KEY") || !strings.Contains(string(out), "AES-256-CBC") {
		t.Fatalf("%s %v", out, err)
	}
}

func TestErrorMessage(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<response status="error"><msg><line>Import of certpush failed. Private key does not match certificate.</line></msg></response>`)
	}))
	defer srv.Close()
	leaf, key := testcert.SelfSigned("fw")
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", Insecure: true})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "PAN-OS reported failure") || strings.Contains(err.Error(), "does not match") {
		t.Fatalf("got %v", err)
	}
}

func TestPanoramaProfileAndPartialCommit(t *testing.T) {
	// On Panorama its own SSL/TLS service profiles live under
	// /config/panorama; /config/shared there is device-group config.
	for _, model := range []string{"Panorama", "M-200"} {
		srv, f := newFake(t, model)
		leaf, key := testcert.SelfSigned("pano.example.com")
		d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", TLSProfile: "pano-tls", Commit: true, CommitAdmin: "certpush",
			Insecure: true, pollEvery: time.Millisecond})
		if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
			t.Fatal(err)
		}
		want := "import keypair certpush|set /config/panorama/ssl-tls-service-profile/entry[@name='pano-tls'] <certificate>certpush</certificate>" +
			"|commit <commit><partial><admin><member>certpush</member></admin></partial></commit>"
		if strings.Join(f.ops, "|") != want {
			t.Fatalf("%s ops %v", model, f.ops)
		}
	}
}

func TestCommitAdminValidated(t *testing.T) {
	if _, err := New(Config{BaseURL: "https://fw", APIKey: "k", CommitAdmin: "a</member>"}); err == nil {
		t.Fatal("expected error for markup in admin name")
	}
}

func TestCommitJobTimeout(t *testing.T) {
	srv, f := newFake(t, "PA-VM")
	f.neverFinish = true
	leaf, key := testcert.SelfSigned("fw01.example.com")
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", Commit: true, FullCommit: true, CommitTimeout: 20 * time.Millisecond, Insecure: true, pollEvery: time.Millisecond})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "commit job 17 still \"ACT\" after 20ms") {
		t.Fatalf("got %v", err)
	}
}

func TestFailedPartialCommit(t *testing.T) {
	srv, f := newFake(t, "Panorama")
	f.failCommit = true

	t.Setenv("CERTPUSH_PALOALTO_URL", srv.URL)
	t.Setenv("CERTPUSH_PALOALTO_API_KEY", "k")
	t.Setenv("CERTPUSH_PALOALTO_TLS_PROFILE", "pano-tls")
	t.Setenv("CERTPUSH_PALOALTO_CERT_NAME", "certpush")
	t.Setenv("CERTPUSH_PALOALTO_COMMIT", "true")
	t.Setenv("CERTPUSH_PALOALTO_COMMIT_ADMIN", "fake-admin")
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.HTTPClient = srv.Client()
	cfg.pollEvery = time.Millisecond
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	leaf, priv := testcert.SelfSigned("panorama.example.test")
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: priv})
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "commit job 17 finished with FAIL") {
		t.Fatalf("PAN-OS failed job was not surfaced: %v", err)
	}
	want := "import keypair certpush|set /config/panorama/ssl-tls-service-profile/entry[@name='pano-tls'] <certificate>certpush</certificate>" +
		"|commit <commit><partial><admin><member>fake-admin</member></admin></partial></commit>"
	if strings.Join(f.ops, "|") != want || f.jobPolls != 2 {
		t.Fatalf("wrong PAN-OS partial commit flow: ops=%v polls=%d", f.ops, f.jobPolls)
	}
}

// The import's URL query carries the key's passphrase, and a transport
// error prints the URL: the passphrase must not reach the error.
func TestImportTransportErrorHidesPassphrase(t *testing.T) {
	srv, _ := newFake(t, "PA-VM")
	var sent string
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test server
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if q := r.URL.Query(); q.Get("type") == "import" {
			sent = q.Get("passphrase")
			return nil, errors.New("connection reset by peer")
		}
		return tr.RoundTrip(r)
	})}
	leaf, key := testcert.SelfSigned("fw01.example.com")
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", HTTPClient: client})
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "paloalto: import: publication outcome unknown") {
		t.Fatalf("got %v", err)
	}
	if sent == "" || strings.Contains(err.Error(), sent) {
		t.Fatalf("passphrase %q not redacted: %v", sent, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConfigFromEnvCommitsByDefault(t *testing.T) {
	t.Setenv("CERTPUSH_PALOALTO_URL", "https://fw01.example.com")
	t.Setenv("CERTPUSH_PALOALTO_API_KEY", "k")
	t.Setenv("CERTPUSH_PALOALTO_COMMIT", "")
	t.Setenv("CERTPUSH_PALOALTO_COMMIT_TIMEOUT", "")
	c, err := ConfigFromEnv()
	if err != nil || !c.Commit || c.CommitTimeout != 10*time.Minute {
		t.Fatalf("%+v %v", c, err)
	}
}

// The management web server restarts while the commit job runs: the polls
// that find nobody home must not turn a good commit into a failure.
func TestCommitPollSurvivesWebServerRestart(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	for name, away := range map[string]func() (*http.Response, error){
		"connection refused": func() (*http.Response, error) { return nil, refused },
		"connection cut":     func() (*http.Response, error) { return nil, io.EOF },
		"502": func() (*http.Response, error) {
			return &http.Response{StatusCode: 502, Body: io.NopCloser(strings.NewReader("away")), Header: http.Header{}}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, f := newFake(t, "PA-VM")
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test server
			polls := 0
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.GetBody != nil {
					b, _ := r.GetBody()
					body, _ := io.ReadAll(b)
					if strings.Contains(string(body), "type=op") {
						if polls++; polls <= 3 {
							return away()
						}
					}
				}
				return tr.RoundTrip(r)
			})}
			leaf, key := testcert.SelfSigned("fw01.example.com")
			d, err := New(Config{BaseURL: srv.URL, APIKey: "k", Commit: true, FullCommit: true, HTTPClient: client, pollEvery: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
				t.Fatal(err)
			}
			if polls < 5 || f.jobPolls != 2 {
				t.Fatalf("polls %d, answered %d", polls, f.jobPolls)
			}
		})
	}
}

// A web server that never comes back ends at the commit timeout, and an
// answer from PAN-OS itself ends the run at once.
func TestCommitPollGivesUp(t *testing.T) {
	for _, c := range []struct {
		name string
		code int
		body string
		want string
		max  int // polls
	}{
		{"never back", 503, "", "HTTP 503", 1 << 20},
		{"key revoked", 403, `<response status="error" code="403"><msg><line>refused</line></msg></response>`, "HTTP 403", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, _ := newFake(t, "PA-VM")
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test server
			polls := 0
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.GetBody != nil {
					b, _ := r.GetBody()
					body, _ := io.ReadAll(b)
					if strings.Contains(string(body), "type=op") {
						polls++
						return &http.Response{StatusCode: c.code, Body: io.NopCloser(strings.NewReader(c.body)), Header: http.Header{}}, nil
					}
				}
				return tr.RoundTrip(r)
			})}
			leaf, key := testcert.SelfSigned("fw01.example.com")
			timeout := 10 * time.Second
			if c.max > 1 {
				timeout = 400 * time.Millisecond // this case explicitly tests expiry after retries
			}
			d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", Commit: true, FullCommit: true, CommitTimeout: timeout, HTTPClient: client, pollEvery: time.Millisecond})
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "commit job 17") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v", err)
			}
			if polls > c.max || (c.max > 1 && polls < 2) {
				t.Fatalf("%d polls", polls)
			}
		})
	}
}

// A poll that never gets its answer ends at the commit timeout too, not at
// the HTTP client's own, and an answer after it doesn't count.
func TestCommitTimeoutCutsAPoll(t *testing.T) {
	srv, _ := newFake(t, "PA-VM")
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test server
	commits := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.GetBody != nil {
			b, _ := r.GetBody()
			body, _ := io.ReadAll(b)
			if strings.Contains(string(body), "type=commit") {
				commits++
			}
			if strings.Contains(string(body), "type=op") {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
		}
		return tr.RoundTrip(r)
	})}
	leaf, key := testcert.SelfSigned("fw01.example.com")
	d, err := New(Config{BaseURL: srv.URL, APIKey: "k", Commit: true, FullCommit: true, CommitTimeout: 50 * time.Millisecond, HTTPClient: client, pollEvery: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "commit job 17") || !strings.Contains(err.Error(), "after 50ms") {
		t.Fatalf("got %v", err)
	}
	if took := time.Since(start); took > 5*time.Second || commits != 1 {
		t.Fatalf("took %s, %d commits", took, commits)
	}
}

func TestCertNameRules(t *testing.T) {
	for name, ok := range map[string]bool{"": true, "www.example.com": true, strings.Repeat("a", 63): true,
		strings.Repeat("a", 64): false, "a'b": false} {
		_, err := New(Config{BaseURL: "https://fw01.example.com", APIKey: "k", CertName: name})
		if (err == nil) != ok {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// A full commit also commits other admins' pending changes, so it needs
// FullCommit; without it, or the admin for a partial commit, New refuses
// before anything is changed.
func TestCommitNeedsAdminOrFullCommit(t *testing.T) {
	_, err := New(Config{BaseURL: "https://fw", APIKey: "k", Commit: true})
	if err == nil || !strings.Contains(err.Error(), "CERTPUSH_PALOALTO_COMMIT_ADMIN") || !strings.Contains(err.Error(), "CERTPUSH_PALOALTO_FULL_COMMIT") {
		t.Fatalf("got %v", err)
	}
	if _, err := New(Config{BaseURL: "https://fw", APIKey: "k", Commit: true, CommitAdmin: "certpush", FullCommit: true}); err == nil || !strings.Contains(err.Error(), "set only one") {
		t.Fatalf("both settings: %v", err)
	}
	for _, c := range []Config{
		{BaseURL: "https://fw", APIKey: "k", Commit: true, CommitAdmin: "certpush"},
		{BaseURL: "https://fw", APIKey: "k", Commit: true, FullCommit: true},
		{BaseURL: "https://fw", APIKey: "k"},
	} {
		if _, err := New(c); err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
	}
}
