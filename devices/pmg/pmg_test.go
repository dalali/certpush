package pmg

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type fakePMG struct {
	uploads map[string]url.Values
	order   []string
	logins  int
	// dropAPI closes the connection on the api upload, as pmgproxy does
	// when it restarts.
	dropAPI bool
	// dropSMTP does the same on the smtp upload.
	dropSMTP       bool
	truncateStatus int
	// noTicket answers the sign-in without a ticket.
	noTicket bool
}

func fake(t *testing.T, f *fakePMG) *httptest.Server {
	f.uploads = map[string]url.Values{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api2/json/access/ticket" {
			_ = r.ParseForm()
			if r.Method != http.MethodPost || r.PostForm.Get("username") != "root@pam" || r.PostForm.Get("password") != "pw" {
				w.WriteHeader(401)
				_, _ = io.WriteString(w, `{"data":null,"message":"fake: login refused\n"}`)
				return
			}
			f.logins++
			if f.noTicket {
				_, _ = io.WriteString(w, `{"data":{"username":"root@pam"}}`)
				return
			}
			_, _ = io.WriteString(w, `{"data":{"ticket":"PMG:root@pam:T","CSRFPreventionToken":"C","username":"root@pam","role":"root"}}`)
			return
		}
		c, err := r.Cookie("PMGAuthCookie")
		if err != nil || c.Value != "PMG:root@pam:T" {
			w.WriteHeader(401)
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("CSRFPreventionToken") != "C" {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"data":null,"message":"fake: bad CSRF token\n"}`)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api2/json/nodes":
			_, _ = io.WriteString(w, `{"data":[{"node":"pmg"}]}`)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api2/json/nodes/pmg/certificates/custom/"):
			typ := strings.TrimPrefix(r.URL.Path, "/api2/json/nodes/pmg/certificates/custom/")
			_ = r.ParseForm()
			if typ != "api" && typ != "smtp" {
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"data":null,"errors":{"type":"fake: type must be api or smtp"}}`)
				return
			}
			f.uploads[typ] = r.PostForm
			f.order = append(f.order, typ)
			if typ == "api" && f.dropAPI || typ == "smtp" && f.dropSMTP {
				hj, _ := w.(http.Hijacker)
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
				return
			}
			if f.truncateStatus != 0 {
				if f.truncateStatus == http.StatusTemporaryRedirect {
					w.Header().Set("Location", "/must-not-replay-upload")
				}
				w.Header().Set("Content-Length", "4096")
				w.WriteHeader(f.truncateStatus)
				_, _ = io.WriteString(w, "synthetic private reply")
				return
			}
			_, _ = io.WriteString(w, `{"data":{"filename":"/etc/pmg/pmg-`+typ+`.pem"}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func cert(t *testing.T) certpush.Certificate {
	leaf, key := testcert.SelfSigned("pmg.example.com")
	return certpush.Certificate{CertPEM: leaf, ChainPEM: []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), KeyPEM: key}
}

func TestInstallAPIOnlyByDefault(t *testing.T) {
	f := &fakePMG{}
	srv := fake(t, f)
	d, err := New(Config{BaseURL: srv.URL, Username: "root@pam", Password: "pw", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	c := cert(t)
	if err := d.Install(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if len(f.order) != 1 || f.order[0] != "api" {
		t.Fatalf("want only the api certificate, got %v", f.order)
	}
	up := f.uploads["api"]
	if up.Get("certificates") != string(c.FullChain()) || up.Get("key") != string(c.KeyPEM) || up.Get("force") != "1" || up.Get("restart") != "1" {
		t.Fatal("unexpected upload form")
	}
}

func TestInstallBothTypesSMTPFirst(t *testing.T) {
	f := &fakePMG{dropAPI: true}
	srv := fake(t, f)
	d, err := New(Config{BaseURL: srv.URL, Username: "root@pam", Password: "pw", Types: []string{"api", "smtp"}, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), cert(t)); !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("an interrupted upload must not confirm the install: %v", err)
	}
	if strings.Join(f.order, ",") != "smtp,api" {
		t.Fatalf("want smtp then api, got %v", f.order)
	}
}

func TestNodeFromSettings(t *testing.T) {
	f := &fakePMG{}
	srv := fake(t, f)
	d, _ := New(Config{BaseURL: srv.URL, Username: "root@pam", Password: "pw", Node: "other", Insecure: true})
	err := d.Install(context.Background(), cert(t))
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("the given node must be used: %v", err)
	}
}

func TestBadPassword(t *testing.T) {
	srv := fake(t, &fakePMG{})
	d, _ := New(Config{BaseURL: srv.URL, Username: "root@pam", Password: "wrong", Insecure: true})
	err := d.Install(context.Background(), cert(t))
	if err == nil || !strings.Contains(err.Error(), "fake: login refused") {
		t.Fatalf("want the PMG message, got %v", err)
	}
}

func TestNewChecks(t *testing.T) {
	for _, c := range []Config{
		{BaseURL: "https://pmg", Username: "root", Password: "pw"},
		{BaseURL: "https://pmg", Username: "root@pam", Password: "pw", Types: []string{"web"}},
		{BaseURL: "https://pmg", Username: "root@pam", Password: "pw", Types: []string{"api", "api"}},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("want an error for %+v", c)
		}
	}
	d, err := New(Config{BaseURL: "https://pmg.example.com", Username: "root@pam", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Address() != "pmg.example.com:8006" {
		t.Fatalf("address = %s", d.Address())
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_PMG_URL", "https://pmg:8006")
	t.Setenv("CERTPUSH_PMG_USERNAME", "root@pam")
	t.Setenv("CERTPUSH_PMG_PASSWORD", "pw")
	t.Setenv("CERTPUSH_PMG_TYPES", "api, smtp")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Types, ",") != "api,smtp" {
		t.Fatalf("types = %v", c.Types)
	}
}

func TestMissingKey(t *testing.T) {
	d, _ := New(Config{BaseURL: "https://pmg", Username: "root@pam", Password: "pw"})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("x")}); err == nil {
		t.Fatal("want an error without a key")
	}
}

// Only the api upload, whose restart of pmgproxy drops the connection, may
// end without an answer; a dropped smtp upload is an error.
func TestDroppedConnectionOnlyOKForAPI(t *testing.T) {
	f := &fakePMG{dropSMTP: true}
	srv := fake(t, f)
	d, _ := New(Config{BaseURL: srv.URL, Username: "root@pam", Password: "pw", Types: []string{"api", "smtp"}, Insecure: true})
	if err := d.Install(context.Background(), cert(t)); err == nil || !strings.Contains(err.Error(), "smtp certificate") {
		t.Fatalf("got %v", err)
	}
	if strings.Join(f.order, ",") != "smtp" {
		t.Fatalf("went on after the smtp upload failed: %v", f.order)
	}
}

// A sign-in answer without a ticket stops the run.
func TestSignInWithoutTicket(t *testing.T) {
	f := &fakePMG{noTicket: true}
	srv := fake(t, f)
	d, _ := New(Config{BaseURL: srv.URL, Username: "root@pam", Password: "pw", Insecure: true})
	if err := d.Install(context.Background(), cert(t)); err == nil || !strings.Contains(err.Error(), "no ticket") || len(f.order) != 0 {
		t.Fatalf("got %v, uploads %v", err, f.order)
	}
}

func TestInstallTruncatedUploadReply(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		unknown bool
	}{
		{"success status without complete response", 200, true},
		{"refusal status without complete response", 403, false},
		{"redirect does not replay the upload", 307, false},
		{"server status without complete response", 500, true},
		{"gateway status without complete response", 502, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakePMG{truncateStatus: tc.status}
			srv := fake(t, f)
			d, err := New(Config{BaseURL: srv.URL, Username: strings.Join([]string{"root", "pam"}, "@"), Password: "pw", Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), cert(t))
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || strings.Contains(err.Error(), "synthetic private reply") || len(f.order) != 1 || (tc.status == 307 && !strings.Contains(err.Error(), "307")) {
				t.Fatalf("upload response classification or count incorrect: %v, uploads %d", err, len(f.order))
			}
		})
	}
}
