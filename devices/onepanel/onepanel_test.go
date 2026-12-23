package onepanel

import (
	"context"
	"crypto/md5"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const fixtureKey = "fixture-signing-key"

func fixturePEM() certpush.Certificate {
	leaf, key := testcert.SelfSigned("site.example.test")
	intermediate, _ := testcert.SelfSigned("ca.example.test")
	return certpush.Certificate{CertPEM: leaf, KeyPEM: key, ChainPEM: intermediate}
}

func fakeDevice(t *testing.T, handler http.HandlerFunc) *Device {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	d, err := New(Config{
		BaseURL: server.URL, APIKey: fixtureKey, WebsiteID: 37,
		VerifyAddr: "site.example.test:443", HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// From the vendor's WebsiteHTTPS schema and API envelope:
// https://github.com/1Panel-dev/1Panel/blob/v2.6.1/agent/app/dto/response/website.go
// https://github.com/1Panel-dev/1Panel/blob/v2.6.1/agent/app/api/v2/helper/helper.go
const currentHTTPS = `{"code":200,"data":{"enable":true,"httpConfig":"HTTPToHTTPS","SSLProtocol":["TLSv1.2","TLSv1.3"],"algorithm":"HIGH:!aNULL","hsts":true,"hstsIncludeSubDomains":true,"http3":false,"siteRedirectPort":8443,"redirectPortManaged":true,"httpsPorts":[443,8443]}}`

func TestInstallInitialAndRenewalPreserveSettings(t *testing.T) {
	first, next := fixturePEM(), fixturePEM()
	step := atomic.Int32{}
	d := fakeDevice(t, func(w http.ResponseWriter, r *http.Request) {
		n := step.Add(1)
		if r.URL.Path != "/api/v2/websites/37/https" {
			t.Errorf("unexpected website endpoint")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// https://1panel.pro/docs/v2/dev_manual/api_manual/
		stamp := r.Header.Get("1Panel-Timestamp")
		if stamp == "" || r.Header.Get("1Panel-Token") != fmt.Sprintf("%x", md5.Sum([]byte("1panel"+fixtureKey+stamp))) {
			t.Errorf("invalid request signature")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if n%2 == 1 && r.Method == http.MethodGet {
			fmt.Fprint(w, currentHTTPS)
			return
		}
		if n%2 != 0 || r.Method != http.MethodPost {
			t.Errorf("request %d: unexpected HTTP method %s", n, r.Method)
			return
		}
		var got struct {
			ID           uint64   `json:"websiteId"`
			Enable       bool     `json:"enable"`
			Mode         string   `json:"httpConfig"`
			Protocols    []string `json:"SSLProtocol"`
			Ciphers      string   `json:"algorithm"`
			HSTS         bool     `json:"hsts"`
			Subdomains   bool     `json:"hstsIncludeSubDomains"`
			HTTP3        bool     `json:"http3"`
			RedirectPort int      `json:"httpsRedirectPort"`
			Ports        []int    `json:"httpsPorts"`
			Type         string   `json:"type"`
			ImportType   string   `json:"importType"`
			Certificate  string   `json:"certificate"`
			PrivateKey   string   `json:"privateKey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error("upload did not contain valid JSON")
		}
		want := first
		if n == 4 {
			want = next
		}
		if got.ID != 37 || got.Type != "manual" || got.ImportType != "paste" ||
			got.Certificate != string(want.FullChain()) || got.PrivateKey != string(want.KeyPEM) {
			t.Error("request did not apply the matching PEM chain and key to the configured website")
		}
		if !got.Enable || got.Mode != "HTTPToHTTPS" || !reflect.DeepEqual(got.Protocols, []string{"TLSv1.2", "TLSv1.3"}) ||
			got.Ciphers != "HIGH:!aNULL" || !got.HSTS || !got.Subdomains || got.HTTP3 || got.RedirectPort != 8443 ||
			!reflect.DeepEqual(got.Ports, []int{443, 8443}) {
			t.Error("upload did not preserve HTTPS settings")
		}
		fmt.Fprint(w, currentHTTPS)
	})
	if d.Name() != "onepanel" || d.Address() != "site.example.test:443" {
		t.Fatal("device name or verification address is wrong")
	}
	for _, cert := range []certpush.Certificate{first, next} {
		if err := d.Install(context.Background(), cert); err != nil {
			t.Fatal(err)
		}
	}
	if step.Load() != 4 {
		t.Fatalf("got %d requests; want GET and POST for each install", step.Load())
	}
}

func TestInstallRejectsUnconfiguredHTTPSWithoutWrite(t *testing.T) {
	d := fakeDevice(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("unexpected write")
		}
		fmt.Fprint(w, `{"code":200,"data":{"enable":false}}`)
	})
	if err := d.Install(context.Background(), fixturePEM()); err == nil || !strings.Contains(err.Error(), "already be enabled") {
		t.Fatalf("got %v; want HTTPS prerequisite error", err)
	}
}

func TestInstallChecksAPIErrorWithoutEchoingIt(t *testing.T) {
	d := fakeDevice(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, currentHTTPS)
			return
		}
		fmt.Fprint(w, `{"code":400,"message":"rejected fixture-signing-key and fixture-private-key"}`)
	})
	err := d.Install(context.Background(), fixturePEM())
	if err == nil || !strings.Contains(err.Error(), "API code 400") {
		t.Fatalf("got %v; want API error", err)
	}
	if strings.Contains(err.Error(), "fixture-") {
		t.Error("API error leaked the response details")
	}
}

func TestInstallRefusesUploadRedirect(t *testing.T) {
	var reached atomic.Bool
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached.Store(true)
	}))
	defer redirect.Close()
	d := fakeDevice(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, currentHTTPS)
		} else {
			http.Redirect(w, r, redirect.URL, http.StatusTemporaryRedirect)
		}
	})
	err := d.Install(context.Background(), fixturePEM())
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") || reached.Load() {
		t.Fatal("redirect should fail without following the new location")
	}
}

func TestNewRejectsCleartextPanel(t *testing.T) {
	_, err := New(Config{BaseURL: "http://panel.example.test", APIKey: fixtureKey,
		WebsiteID: 37, VerifyAddr: "site.example.test:443"})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("got %v; want HTTPS prerequisite error", err)
	}
}

func TestInstallRejectsMismatchedKeyBeforeAnyRequest(t *testing.T) {
	var called atomic.Bool
	d := fakeDevice(t, func(http.ResponseWriter, *http.Request) { called.Store(true) })
	cert := fixturePEM()
	cert.KeyPEM = fixturePEM().KeyPEM
	err := d.Install(context.Background(), cert)
	if err == nil || !strings.Contains(err.Error(), "matching PEM private key") || called.Load() {
		t.Fatal("mismatched key should be rejected before contacting the API")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_ONEPANEL_URL", "https://panel.example.test:18443")
	t.Setenv("CERTPUSH_ONEPANEL_API_KEY", fixtureKey)
	t.Setenv("CERTPUSH_ONEPANEL_WEBSITE_ID", "37")
	t.Setenv("CERTPUSH_ONEPANEL_VERIFY_ADDR", "site.example.test:443")
	c, err := ConfigFromEnv()
	if err != nil || c.WebsiteID != 37 || c.APIKey != fixtureKey || c.BaseURL != "https://panel.example.test:18443" || c.VerifyAddr != "site.example.test:443" {
		t.Fatal("configuration not read from the environment")
	}
	t.Setenv("CERTPUSH_ONEPANEL_WEBSITE_ID", "0")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected a configuration error for zero website ID")
	}
}

func TestInstallRejectsIncompleteSettingsWithoutWrite(t *testing.T) {
	d := fakeDevice(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("unexpected write")
		}
		fmt.Fprint(w, `{"code":200,"data":{"enable":true,"httpConfig":"HTTPAlso"}}`)
	})
	if err := d.Install(context.Background(), fixturePEM()); err == nil || !strings.Contains(err.Error(), "incomplete website HTTPS settings") {
		t.Fatalf("got %v; want settings error", err)
	}
}
