package imperva

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func config() Config {
	return Config{APIID: "fake-id", APIKey: "fake-api-key", SiteID: "82", Host: "edge.example.test"}
}

func TestConfiguration(t *testing.T) {
	for _, c := range []Config{
		{APIID: "id", APIKey: "key", SiteID: "0", Host: "edge.example.test"},
		{APIID: "id", APIKey: "key", SiteID: "01", Host: "edge.example.test"},
		{APIID: "id", APIKey: "key", SiteID: "1", Host: "192.0.2.1"},
		{APIID: "id", APIKey: "key", SiteID: "1", Host: "bad/.example.test"},
		{APIID: "id", APIKey: "", SiteID: "1", Host: "edge.example.test"},
	} {
		if _, err := New(c); err == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
	t.Setenv("CERTPUSH_IMPERVA_API_ID", "fake-id")
	t.Setenv("CERTPUSH_IMPERVA_API_KEY", "fake-api-key")
	t.Setenv("CERTPUSH_IMPERVA_SITE_ID", "82")
	t.Setenv("CERTPUSH_IMPERVA_HOST", "EDGE.EXAMPLE.TEST.")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil || d.Address() != "edge.example.test:443" || d.Name() != "imperva" || d.endpoint != uploadURL {
		t.Fatalf("unexpected provider configuration: %v", err)
	}
}

func TestDefaultTransportUsesHTTPSProxy(t *testing.T) {
	const child = "CERTPUSH_IMPERVA_PROXY_TEST_CHILD"
	const proxyURL = "http://proxy.example.test:8080"
	if os.Getenv(child) == "" {
		// net/http reads the environment once per process. Use a fresh
		// process to avoid changing proxy behavior in unrelated tests.
		t.Setenv(child, "1")
		t.Setenv("HTTPS_PROXY", proxyURL)
		t.Setenv("NO_PROXY", "")
		t.Setenv("no_proxy", "")
		cmd := exec.Command(os.Args[0], "-test.run=^TestDefaultTransportUsesHTTPSProxy$")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("proxy check failed: %v\n%s", err, out)
		}
		return
	}
	d, err := New(config())
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, d.endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := d.client.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatal("default transport does not use a proxy selector")
	}
	proxy, err := tr.Proxy(req)
	if err != nil || proxy == nil || proxy.String() != proxyURL {
		t.Fatal("default transport did not select the configured HTTPS proxy")
	}
}

func TestUpload(t *testing.T) {
	c := config()
	leaf, key := testcert.SelfSigned(c.Host)
	for _, tt := range []struct {
		kind, reply, want string
		code              int
	}{
		{"accepted", `{"res":0}`, "", 200},
		{"remote rejection", `{"res":2,"res_message":"fake-api-key"}`, "result 2", 200},
		{"not json", "fake-api-key", "invalid upload response", 200},
		{"missing status", `{"message":"fake-api-key"}`, "invalid upload response", 200},
		{"oversize", strings.Repeat("z", maxReply+1), "invalid upload response", 200},
		{"bad status", "fake-api-key", "HTTP 400", 400},
		{"redirect", "fake-api-key", "HTTP 307", 307},
	} {
		t.Run(tt.kind, func(t *testing.T) {
			d, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/api/prov/v1/sites/customCertificate/upload" || r.URL.RawQuery != "" || r.ParseForm() != nil {
					t.Error("unexpected upload request")
				}
				if r.Header.Get("X-API-Id") != c.APIID || r.Header.Get("X-API-Key") != c.APIKey ||
					r.FormValue("api_id") != "" || r.FormValue("api_key") != "" || r.FormValue("site_id") != c.SiteID ||
					r.FormValue("certificate") != base64.StdEncoding.EncodeToString(leaf) ||
					r.FormValue("private_key") != base64.StdEncoding.EncodeToString(key) ||
					r.FormValue("auth_type") != "ECC" {
					t.Error("upload fields did not match expected synthetic inputs")
				}
				w.Header().Set("Location", "/not-the-upload")
				w.WriteHeader(tt.code)
				_, _ = fmt.Fprint(w, tt.reply)
			}))
			defer server.Close()
			d.client.Transport = server.Client().Transport
			d.endpoint = server.URL + "/api/prov/v1/sites/customCertificate/upload"
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("want %q, got %v", tt.want, err)
			}
			if requests.Load() != 1 || err != nil && strings.Contains(err.Error(), c.APIKey) {
				t.Fatal("request was repeated or credentials appeared in an error")
			}
			wantUnknown := tt.kind == "not json" || tt.kind == "missing status" || tt.kind == "oversize" || tt.kind == "redirect"
			if errors.Is(err, certpush.ErrOutcomeUnknown) != wantUnknown {
				t.Fatal("unexpected upload outcome classification")
			}
		})
	}
}

type badTransport struct{}

func (badTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("fake-api-key")
}

func TestRejectBeforeUpload(t *testing.T) {
	c := config()
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	d.client.Transport = badTransport{}
	leaf, key := testcert.SelfSigned(c.Host)
	wrong, wrongKey := testcert.SelfSigned("wrong.example.test")
	for _, tt := range []struct {
		cert certpush.Certificate
		want string
	}{
		{certpush.Certificate{CertPEM: leaf, KeyPEM: wrongKey}, "matching PEM"},
		{certpush.Certificate{CertPEM: wrong, KeyPEM: wrongKey}, "does not cover"},
		{certpush.Certificate{CertPEM: append(append([]byte(nil), leaf...), wrong...), KeyPEM: key}, "leaf-first"},
		{certpush.Certificate{CertPEM: append(append([]byte(nil), leaf...), key...), KeyPEM: key}, "PEM certificate bundle"},
		{certpush.Certificate{CertPEM: leaf, KeyPEM: key}, "response unavailable"},
	} {
		err := d.Install(context.Background(), tt.cert)
		if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), c.APIKey) {
			t.Fatalf("want safe error %q; got %v", tt.want, err)
		}
	}
}
