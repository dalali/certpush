package kemp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type upload struct{ cmd, name, replace, body string }

func fake(t *testing.T, ups *[]upload, failWith string) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		user, pass, basic := r.BasicAuth()
		if q.Get("apikey") != "k1" && !(basic && user == "bal" && pass == "pw") {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		*ups = append(*ups, upload{strings.TrimPrefix(r.URL.Path, "/access/"), q.Get("cert"), q.Get("replace"), string(b)})
		w.Header().Set("Content-Type", "text/xml")
		if failWith != "" {
			w.WriteHeader(422)
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="ISO-8859-1"?><Response stat="422" code="fail"><Error>`+failWith+`</Error></Response>`)
			return
		}
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="ISO-8859-1"?><Response stat="200" code="ok"><Success>Certificate Successfully Installed</Success></Response>`)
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
	if err == nil || !strings.Contains(err.Error(), "Invalid certificate") {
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
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	if err == nil || !strings.Contains(err.Error(), "Authorization rejected") {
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
