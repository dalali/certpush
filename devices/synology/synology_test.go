package synology

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// fakeDSM follows the DSM web API as acme.sh deploy/synology_dsm.sh uses it:
// login returns a sid and, when enable_syno_token=yes is in the URL, a
// SynoToken; list (with is_default) and import need both and import records
// the form, with as_default missing when the field was not sent.
type fakeDSM struct {
	mu          sync.Mutex
	certs       []string // descriptions; ids are "id0", "id1"...
	def         int      // index of the default certificate
	imported    map[string]string
	otp         string
	importCount int
}

func (f *fakeDSM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != "/webapi/entry.cgi" {
		http.NotFound(w, r)
		return
	}
	_ = r.ParseForm()
	api, method := r.Form.Get("api"), r.Form.Get("method")
	switch {
	case api == "SYNO.API.Auth" && method == "login":
		if r.Method != http.MethodPost || r.PostForm.Get("passwd") != "pw" {
			_, _ = io.WriteString(w, `{"success":false,"error":{"code":400}}`)
			return
		}
		// Synology DSM Login Web API Guide, Login: otp_code and the
		// 403 (required) and 404 (rejected) two-step error responses.
		if f.otp != "" {
			switch r.PostForm.Get("otp_code") {
			case "":
				_, _ = io.WriteString(w, `{"success":false,"error":{"code":403}}`)
				return
			case f.otp:
			default:
				_, _ = io.WriteString(w, `{"success":false,"error":{"code":404}}`)
				return
			}
		}
		if r.URL.Query().Get("enable_syno_token") != "yes" {
			_, _ = io.WriteString(w, `{"success":true,"data":{"sid":"SID1"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"success":true,"data":{"sid":"SID1","synotoken":"TOK1"}}`)
	case api == "SYNO.API.Auth" && method == "logout":
		_, _ = io.WriteString(w, `{"success":true}`)
	case api == "SYNO.Core.Certificate.CRT" && method == "list":
		if r.Form.Get("_sid") != "SID1" || r.Header.Get("X-SYNO-TOKEN") != "TOK1" {
			_, _ = io.WriteString(w, `{"success":false,"error":{"code":119}}`)
			return
		}
		var items []string
		for i, d := range f.certs {
			def := "false"
			if i == f.def {
				def = "true"
			}
			items = append(items, `{"id":"id`+string(rune('0'+i))+`","desc":"`+d+`","is_default":`+def+`}`)
		}
		_, _ = io.WriteString(w, `{"success":true,"data":{"certificates":[`+strings.Join(items, ",")+`]}}`)
	case api == "SYNO.Core.Certificate" && method == "import":
		// The documented DSM session fields and acme.sh's certificate
		// import request use both the SID and SynoToken on the import URL.
		if r.URL.Query().Get("_sid") != "SID1" || r.URL.Query().Get("SynoToken") != "TOK1" ||
			r.Header.Get("X-SYNO-TOKEN") != "TOK1" {
			_, _ = io.WriteString(w, `{"success":false,"error":{"code":119}}`)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.importCount++
		f.imported = map[string]string{"id": r.FormValue("id"), "desc": r.FormValue("desc")}
		if v, ok := r.MultipartForm.Value["as_default"]; ok {
			f.imported["as_default"] = v[0]
		}
		for _, field := range []string{"key", "cert", "inter_cert"} {
			if fh, _, err := r.FormFile(field); err == nil {
				b, _ := io.ReadAll(fh)
				f.imported[field] = string(b)
			}
		}
		if f.imported["id"] == "" {
			f.certs = append(f.certs, f.imported["desc"])
			if f.imported["as_default"] == "true" {
				f.def = len(f.certs) - 1
			}
		}
		_, _ = io.WriteString(w, `{"success":true,"data":{"id":"new"}}`)
	default:
		_, _ = io.WriteString(w, `{"success":false,"error":{"code":102}}`)
	}
}

func testCert() certpush.Certificate {
	leaf, key := testcert.SelfSigned("nas01.example.com")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	return certpush.Certificate{CertPEM: append(leaf, inter...), KeyPEM: key}
}

func TestCreateThenReplace(t *testing.T) {
	f := &fakeDSM{certs: []string{"synology.com default"}}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", AsDefault: true, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	c := testCert()
	if err := d.Install(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if f.imported["id"] != "" || f.imported["desc"] != "certpush" || f.imported["as_default"] != "true" {
		t.Fatalf("first run should create: %v", f.imported)
	}
	if !strings.Contains(f.imported["inter_cert"], "BEGIN CERTIFICATE") || strings.Count(f.imported["cert"], "BEGIN CERTIFICATE") != 1 {
		t.Fatal("leaf and chain should be split")
	}
	if err := d.Install(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.imported["id"] != "id1" || f.imported["as_default"] != "true" ||
		len(f.certs) != 2 || f.def != 1 || f.importCount != 2 {
		t.Fatalf("second run should replace the existing default without adding another certificate: id=%q, default=%q, certs=%d, default index=%d, imports=%d",
			f.imported["id"], f.imported["as_default"], len(f.certs), f.def, f.importCount)
	}
}

func TestWrongPassword(t *testing.T) {
	srv := httptest.NewTLSServer(&fakeDSM{})
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "nope", Insecure: true})
	err := d.Install(context.Background(), testCert())
	if err == nil || !strings.Contains(err.Error(), "wrong username or password") {
		t.Fatalf("got %v", err)
	}
}

func TestKeepsDefaultFlagWhenNotAsked(t *testing.T) {
	// "certpush" (id1) is already the default; AsDefault false must not clear it.
	f := &fakeDSM{certs: []string{"synology.com default", "certpush"}, def: 1}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Insecure: true})
	if err := d.Install(context.Background(), testCert()); err != nil {
		t.Fatal(err)
	}
	if f.imported["id"] != "id1" || f.imported["as_default"] != "true" {
		t.Fatalf("default certificate should stay default: %v", f.imported)
	}
}

func TestNoDefaultFieldWhenNotAsked(t *testing.T) {
	f := &fakeDSM{certs: []string{"synology.com default", "certpush"}, def: 0}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Insecure: true})
	if err := d.Install(context.Background(), testCert()); err != nil {
		t.Fatal(err)
	}
	if v, ok := f.imported["as_default"]; ok {
		t.Fatalf("as_default should be left out, got %q", v)
	}
}

func TestLoginHints(t *testing.T) {
	for code, want := range map[string]string{"404": "rejected", "401": "disabled", "403": "CERTPUSH_SYNOLOGY_OTP"} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"success":false,"error":{"code":`+code+`}}`)
		}))
		d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Insecure: true})
		err := d.Install(context.Background(), testCert())
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("code %s: got %v", code, err)
		}
	}
}

func TestInstallWithRequiredOTP(t *testing.T) {
	for _, tc := range []struct{ name, otp, want string }{
		{name: "missing", want: "verification code required"},
		{name: "rejected", otp: "222222", want: "verification code rejected"},
		{name: "accepted", otp: "111111"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDSM{certs: []string{"certpush"}, otp: "111111"}
			srv := httptest.NewTLSServer(f)
			t.Cleanup(srv.Close)
			t.Setenv("CERTPUSH_SYNOLOGY_URL", srv.URL)
			t.Setenv("CERTPUSH_SYNOLOGY_USERNAME", "admin")
			t.Setenv("CERTPUSH_SYNOLOGY_PASSWORD", "pw")
			t.Setenv("CERTPUSH_SYNOLOGY_OTP", tc.otp)
			t.Setenv("CERTPUSH_SYNOLOGY_AS_DEFAULT", "false")
			t.Setenv("CERTPUSH_SYNOLOGY_DESCRIPTION", "certpush")
			cfg, err := ConfigFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			cfg.HTTPClient = srv.Client()
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), testCert())
			f.mu.Lock()
			defer f.mu.Unlock()
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) || f.importCount != 0 {
					t.Fatalf("OTP failure = %v, %d imports; want %q and no import", err, f.importCount, tc.want)
				}
				return
			}
			if err != nil || f.importCount != 1 || f.imported["id"] != "id0" || f.imported["as_default"] != "true" {
				t.Fatalf("successful OTP should replace one default certificate: %v, imports=%d, id=%q, default=%q",
					err, f.importCount, f.imported["id"], f.imported["as_default"])
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The import URL carries _sid and SynoToken, and a transport error prints
// the URL: neither may reach the error.
func TestImportTransportErrorHidesSession(t *testing.T) {
	srv := httptest.NewTLSServer(&fakeDSM{certs: []string{"synology.com default"}})
	defer srv.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test server
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("method") == "import" {
			return nil, errors.New("connection reset by peer")
		}
		return tr.RoundTrip(r)
	})}
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: client})
	err := d.Install(context.Background(), testCert())
	if err == nil || !strings.Contains(err.Error(), "connection reset") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "SID1") || strings.Contains(err.Error(), "TOK1") || !strings.Contains(err.Error(), "_sid=***") {
		t.Fatalf("session not redacted: %v", err)
	}
}

func TestConfigFromEnvAsDefaultByDefault(t *testing.T) {
	t.Setenv("CERTPUSH_SYNOLOGY_URL", "https://nas01.example.com:5001")
	t.Setenv("CERTPUSH_SYNOLOGY_USERNAME", "admin")
	t.Setenv("CERTPUSH_SYNOLOGY_PASSWORD", "pw")
	t.Setenv("CERTPUSH_SYNOLOGY_AS_DEFAULT", "")
	c, err := ConfigFromEnv()
	if err != nil || !c.AsDefault {
		t.Fatalf("%+v %v", c, err)
	}
}
