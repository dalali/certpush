package npm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// fakeNPM answers like Nginx Proxy Manager's API (backend/schema).
type fakeNPM struct {
	certs    []map[string]any
	hosts    map[string][]map[string]any
	uploads  map[string]string
	calls    []string
	uploadID string
}

func (f *fakeNPM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if r.URL.Path == "/api/tokens" {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b["identity"] != "admin@example.com" || b["secret"] != "pw" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":{"code":401,"message":"fake: login refused"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"token":"jwt","expires":"2027-01-01"}`))
		return
	}
	if r.Header.Get("Authorization") != "Bearer jwt" {
		w.WriteHeader(401)
		return
	}
	switch {
	case r.URL.Path == "/api/nginx/certificates" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(f.certs)
	case r.URL.Path == "/api/nginx/certificates" && r.Method == http.MethodPost:
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		b["id"] = 7
		f.certs = append(f.certs, b)
		_ = json.NewEncoder(w).Encode(b)
	case strings.HasSuffix(r.URL.Path, "/upload"):
		f.uploadID = strings.Split(r.URL.Path, "/")[4]
		_ = r.ParseMultipartForm(1 << 20)
		f.uploads = map[string]string{}
		for name, fhs := range r.MultipartForm.File {
			fh, _ := fhs[0].Open()
			b, _ := io.ReadAll(fh)
			f.uploads[name] = string(b)
		}
		_, _ = w.Write([]byte(`{}`))
	case r.Method == http.MethodGet:
		kind := strings.TrimPrefix(r.URL.Path, "/api/nginx/")
		_ = json.NewEncoder(w).Encode(f.hosts[kind])
	case r.Method == http.MethodPut:
		_, _ = w.Write([]byte(`{}`))
	default:
		w.WriteHeader(404)
	}
}

func newDev(t *testing.T, f *fakeNPM) *Device {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	d, err := New(Config{BaseURL: srv.URL, Email: "admin@example.com", Password: "pw", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestUpdateAndReloadThroughHost(t *testing.T) {
	leaf, key := testcert.SelfSigned("app.example.com")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	f := &fakeNPM{
		certs: []map[string]any{{"id": 3, "provider": "letsencrypt", "nice_name": "certpush"}, {"id": 5, "provider": "other", "nice_name": "certpush"}},
		hosts: map[string][]map[string]any{"proxy-hosts": {{"id": 1, "certificate_id": 3}}, "redirection-hosts": {{"id": 9, "certificate_id": 5}}},
	}
	d := newDev(t, f)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if f.uploadID != "5" || f.uploads["certificate"] != string(leaf) || f.uploads["certificate_key"] != string(key) ||
		strings.TrimSpace(f.uploads["intermediate_certificate"]) != strings.TrimSpace(string(inter)) {
		t.Fatalf("upload to %s: %v", f.uploadID, f.uploads)
	}
	last := f.calls[len(f.calls)-1]
	if last != "PUT /api/nginx/redirection-hosts/9" {
		t.Fatalf("calls %v", f.calls)
	}
	if d.Created || d.Unused || d.Note() != "" {
		t.Fatalf("created %v unused %v", d.Created, d.Unused)
	}
}

func TestFirstRunCreatesCertificate(t *testing.T) {
	leaf, key := testcert.SelfSigned("app.example.com")
	f := &fakeNPM{hosts: map[string][]map[string]any{}}
	d := newDev(t, f)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if f.uploadID != "7" || !d.Created || !d.Unused || !strings.Contains(d.Note(), "select it once") {
		t.Fatalf("upload %s created %v note %q", f.uploadID, d.Created, d.Note())
	}
	if _, ok := f.uploads["intermediate_certificate"]; ok {
		t.Fatal("empty intermediate sent")
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "PUT") {
			t.Fatalf("host saved with no host using the certificate: %v", f.calls)
		}
	}
}

func TestFailures(t *testing.T) {
	leaf, key := testcert.SelfSigned("app.example.com")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	d := newDev(t, &fakeNPM{})
	d.cfg.Password = "wrong"
	if err := d.Install(context.Background(), cert); err == nil || !strings.Contains(err.Error(), "fake: login refused") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("bad login: %v", err)
	}
	if err := newDev(t, &fakeNPM{}).Install(context.Background(), certpush.Certificate{CertPEM: leaf}); err == nil {
		t.Fatal("no key accepted")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/tokens":
			_, _ = w.Write([]byte(`{"token":"jwt"}`))
		case strings.HasSuffix(r.URL.Path, "/certificates"):
			_, _ = w.Write([]byte(`[{"id":5,"provider":"other","nice_name":"certpush"}]`))
		case strings.HasSuffix(r.URL.Path, "/upload"):
			w.WriteHeader(400)
			_, _ = fmt.Fprint(w, `{"error":{"message":"fake: key refused"}}`)
		}
	}))
	defer srv.Close()
	d, _ = New(Config{BaseURL: srv.URL, Email: "a", Password: "b", HTTPClient: srv.Client()})
	if err := d.Install(context.Background(), cert); err == nil || !strings.Contains(err.Error(), "upload certificate: HTTP 400") || strings.Contains(err.Error(), "fake: key refused") {
		t.Fatalf("refused upload: %v", err)
	}
}

func TestConfig(t *testing.T) {
	t.Setenv("CERTPUSH_NPM_URL", "http://npm.lan:81")
	t.Setenv("CERTPUSH_NPM_EMAIL", "a@b.c")
	t.Setenv("CERTPUSH_NPM_PASSWORD", "x")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, _ := New(c)
	if d.Address() != "npm.lan:443" || d.cfg.Name != "certpush" {
		t.Fatalf("%s %s", d.Address(), d.cfg.Name)
	}
	if _, err := New(Config{BaseURL: "http://x"}); err == nil {
		t.Fatal("missing login accepted")
	}
}

// A certificate that only a stream uses (NPM 2.12+) is still loaded, by
// saving that stream; an NPM without the streams list is no error.
func TestReloadThroughStream(t *testing.T) {
	leaf, key := testcert.SelfSigned("app.example.com")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	f := &fakeNPM{
		certs: []map[string]any{{"id": 5, "provider": "other", "nice_name": "certpush"}},
		hosts: map[string][]map[string]any{"proxy-hosts": {{"id": 1, "certificate_id": 0}}, "streams": {{"id": 4, "certificate_id": 5}}},
	}
	d := newDev(t, f)
	if err := d.Install(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if last := f.calls[len(f.calls)-1]; last != "PUT /api/nginx/streams/4" || d.Unused {
		t.Fatalf("unused %v, calls %v", d.Unused, f.calls)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/nginx/streams" {
			w.WriteHeader(404)
			return
		}
		(&fakeNPM{certs: f.certs, hosts: map[string][]map[string]any{}}).ServeHTTP(w, r)
	}))
	defer srv.Close()
	d, _ = New(Config{BaseURL: srv.URL, Email: "admin@example.com", Password: "pw", HTTPClient: srv.Client()})
	if err := d.Install(context.Background(), cert); err != nil || !d.Unused {
		t.Fatalf("an NPM without streams: %v, unused %v", err, d.Unused)
	}
}

// Only the streams list may be missing (an NPM older than 2.12): a 404 for
// a host list is an error, not a list to skip.
func TestNotFoundSkippedOnlyForStreams(t *testing.T) {
	leaf, key := testcert.SelfSigned("app.example.com")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	base := &fakeNPM{
		certs: []map[string]any{{"id": 5, "provider": "other", "nice_name": "certpush"}},
		hosts: map[string][]map[string]any{"streams": {{"id": 4, "certificate_id": 5}}},
	}
	for _, kind := range []string{"proxy-hosts", "redirection-hosts", "dead-hosts"} {
		t.Run(kind, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/nginx/"+kind {
					w.WriteHeader(404)
					return
				}
				base.ServeHTTP(w, r)
			}))
			defer srv.Close()
			d, _ := New(Config{BaseURL: srv.URL, Email: "admin" + "@" + "example.com", Password: "pw", HTTPClient: srv.Client()})
			err := d.Install(context.Background(), cert)
			if err == nil || !strings.Contains(err.Error(), "npm: list "+kind) || !strings.Contains(err.Error(), "404") {
				t.Fatalf("got %v", err)
			}
		})
	}
}
