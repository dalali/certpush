package kemp

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type upload struct{ method, contentType, cmd, name, replace, body string }

func fake(t *testing.T, ups *[]upload, failWith string) *httptest.Server {
	srv := listingServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		user, pass, basic := r.BasicAuth()
		if q.Get("apikey") != "k1" && !(basic && user == "bal" && pass == "pw") {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		*ups = append(*ups, upload{r.Method, r.Header.Get("Content-Type"),
			strings.TrimPrefix(r.URL.Path, "/access/"), q.Get("cert"), q.Get("replace"), string(b)})
		w.Header().Set("Content-Type", "text/xml")
		if failWith != "" {
			w.WriteHeader(422)
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="ISO-8859-1"?><Response stat="422" code="fail"><Error>`+failWith+`</Error></Response>`)
			return
		}
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="ISO-8859-1"?><Response stat="200" code="ok"><Success>Certificate Successfully Installed</Success></Response>`)
		// A synthetic final XML comment is not another application result.
		_, _ = io.WriteString(w, "\n<!-- fixture annotation -->\n")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func cert() certpush.Certificate {
	leaf, key := testcert.SelfSigned("app.example.com")
	ca1, _ := testcert.SelfSigned("Intermediate 1")
	ca2, _ := testcert.SelfSigned("Intermediate 2")
	return certpush.Certificate{CertPEM: leaf, ChainPEM: append(ca1, ca2...), KeyPEM: key}
}

func TestInstall(t *testing.T) {
	var ups []upload
	srv := fake(t, &ups, "")
	d, err := New(Config{BaseURL: srv.URL, APIKey: "k1", CertName: "app", HTTPSAddr: "10.0.0.5:443", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	c := cert()
	if err := d.Install(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if len(ups) != 3 {
		t.Fatalf("uploads = %+v", ups)
	}
	for i, u := range ups {
		if u.method != http.MethodPost || u.contentType != "application/octet-stream" {
			t.Fatalf("upload %d must be a binary POST, got %s %q", i, u.method, u.contentType)
		}
	}
	for i := range 2 {
		u := ups[i]
		if u.cmd != "addintermediate" || u.replace != "" || strings.Count(u.body, "BEGIN CERTIFICATE") != 1 ||
			!regexp.MustCompile(`^certpushica[a-p]{20}$`).MatchString(u.name) {
			t.Fatalf("intermediate %d = %+v", i, u)
		}
	}
	if ups[0].name == ups[1].name {
		t.Fatal("two intermediates share a name")
	}
	if u := ups[2]; u.cmd != "addcert" || u.name != "app" || u.replace != "1" ||
		!strings.HasPrefix(u.body, "-----BEGIN EC PRIVATE KEY") || strings.Count(u.body, "BEGIN CERTIFICATE") != 1 {
		t.Fatalf("addcert = %+v", u)
	}
}

func TestBasicAuthAndRefusal(t *testing.T) {
	var ups []upload
	srv := fake(t, &ups, "Invalid certificate")
	d, _ := New(Config{BaseURL: srv.URL, Username: "bal", Password: "pw", CertName: "app", HTTPSAddr: "10.0.0.5:443", Insecure: true})
	err := d.Install(context.Background(), cert())
	if err == nil || (!strings.Contains(err.Error(), "the LoadMaster refused it") || strings.Contains(err.Error(), "Invalid certificate")) {
		t.Fatalf("got %v", err)
	}
	d, _ = New(Config{BaseURL: srv.URL, Username: "bal", Password: "bad", CertName: "app", HTTPSAddr: "10.0.0.5:443", Insecure: true})
	if err := d.Install(context.Background(), cert()); err == nil || !strings.Contains(err.Error(), "refused the login") {
		t.Fatalf("got %v", err)
	}
}

func TestKeyNotInErrors(t *testing.T) {
	d, _ := New(Config{BaseURL: "https://127.0.0.1:1", APIKey: "secret-key-123", CertName: "app", HTTPSAddr: "10.0.0.5:443"})
	err := d.Install(context.Background(), cert())
	if err == nil || strings.Contains(err.Error(), "secret-key-123") {
		t.Fatalf("got %v", err)
	}
}

func TestAPIRefusalRedactsSyntheticKey(t *testing.T) {
	// Progress LoadMaster APIv1 uses XML application-status responses.
	// Check the defensive boundary with a synthetic identifier only.
	const synthetic = "fixture-key"
	srv := listingServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Response stat="422" code="fail"><Error>Authorization rejected: `+synthetic+`</Error></Response>`)
	}))
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, APIKey: synthetic, CertName: "app", HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), cert())
	if err == nil || (!strings.Contains(err.Error(), "the LoadMaster refused it") || strings.Contains(err.Error(), "Authorization rejected")) {
		t.Fatal("the device refusal was not surfaced")
	}
	if strings.Contains(err.Error(), synthetic) {
		t.Fatal("a synthetic key was exposed in the application error")
	}
}

func TestNewChecks(t *testing.T) {
	for _, c := range []Config{
		{BaseURL: "https://lm", CertName: "app", HTTPSAddr: "x:443"},
		{BaseURL: "https://lm", APIKey: "k", CertName: "a b", HTTPSAddr: "x:443"},
		{BaseURL: "https://lm", APIKey: "k", CertName: "app"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("want an error for %+v", c)
		}
	}
}

// Only the certificate that comes back settles whether an intermediate that
// can't be added is there: not the words of the refusal, whatever it was.
func TestIntermediateReadBack(t *testing.T) {
	leafPEM, icaPEM, key := testcert.Issued(false, "app.example.com")
	ica, _ := pem.Decode(icaPEM)
	leaf, _ := pem.Decode(leafPEM)
	answer := func(cert string) string {
		return "<Response stat=\"200\" code=\"ok\"><Success><Data><certificate>" + cert + "</certificate></Data></Success></Response>"
	}
	for _, c := range []struct {
		name, refusal, back, want string
	}{
		{"PEM", "fake: already exists", answer(string(pem.EncodeToMemory(ica))), ""},
		{"base64 only", "fake: already exists", answer("\n" + base64.StdEncoding.EncodeToString(ica.Bytes) + "\n"), ""},
		{"other words", "fake: taken", answer(string(pem.EncodeToMemory(ica))), ""},
		{"another certificate", "fake: already exists", answer(string(pem.EncodeToMemory(leaf))), "another certificate under that name"},
		{"another object exists", "fake: this group already exists", "<Response code=\"fail\"><Error>fake: no such intermediate</Error></Response>", "can't be read back"},
		{"no certificate in the answer", "fake: already exists", answer(""), "holds no certificate"},
		{"not XML", "fake: already exists", "fake", "holds no certificate"},
		{"not base64", "fake: already exists", answer("fake!"), "holds no certificate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			switched := false
			srv := listingServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST /access/addintermediate":
					fmt.Fprintf(w, "<Response code=\"fail\"><Error>%s</Error></Response>", c.refusal)
				case "GET /access/readintermediate":
					fmt.Fprint(w, c.back)
				case "POST /access/addcert":
					switched = true
					fmt.Fprint(w, "<Response stat=\"200\" code=\"ok\"><Success>fake: done</Success></Response>")
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "k", CertName: "www", HTTPSAddr: "vs.example.com:443", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leafPEM, ChainPEM: icaPEM, KeyPEM: key})
			if c.want == "" && (err != nil || !switched) || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || switched) {
				t.Fatalf("switched %v, error %v", switched, err)
			}
		})
	}
}

func TestRedirectPolicyAlsoAppliesToSuppliedClient(t *testing.T) {
	for _, supplied := range []bool{false, true} {
		t.Run(fmt.Sprintf("supplied=%t", supplied), func(t *testing.T) {
			cfg := Config{
				BaseURL: "https://management.example.test", APIKey: "fixture",
				CertName: "example-cert", HTTPSAddr: "service.example.test:443",
			}
			if supplied {
				cfg.HTTPClient = &http.Client{}
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if d.client.CheckRedirect == nil {
				t.Fatal("Kemp client has no redirect policy")
			}
			original, _ := http.NewRequest(http.MethodGet, "https://management.example.test/first", nil)
			same, _ := http.NewRequest(http.MethodGet, "https://management.example.test/next", nil)
			if err := d.client.CheckRedirect(same, []*http.Request{original}); err != nil {
				t.Fatalf("same-origin redirect was refused: %v", err)
			}
			other, _ := http.NewRequest(http.MethodGet, "https://other.example.test/next", nil)
			var refusal interface{ RedirectRefused() bool }
			if err := d.client.CheckRedirect(other, []*http.Request{original}); !errors.As(err, &refusal) || !refusal.RedirectRefused() {
				t.Fatalf("want typed cross-origin refusal, got %v", err)
			}
		})
	}
}
