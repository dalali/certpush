package proxmox

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// Synthetic data carries fixture fingerprints and exercises the candidate
// parser constraints. It is not evidence of the PBS API response schema.
func syntheticReceipt(product string, raw []byte) []byte {
	ids, e := fingerprintChain(raw)
	if e != nil {
		panic(e)
	}
	items := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		items = append(items, map[string]string{"fingerprint": hex.EncodeToString(id[:])})
	}
	var data any = items[0]
	if product == "pbs" {
		data = items
	}
	out, e := json.Marshal(map[string]any{"data": data})
	if e != nil {
		panic(e)
	}
	return out
}

func TestInstallPostsCertAndKey(t *testing.T) {
	var got *http.Request
	var form map[string][]string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		_ = r.ParseForm()
		form = r.PostForm
		_, _ = w.Write(syntheticReceipt("pve", []byte(r.PostForm.Get("certificates"))))
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Node: "pve01", TokenID: "certpush@pve!deploy", TokenSecret: "s3cret", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	leaf, inter, key := testcert.Issued(false, "fixture.example.test")
	input := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
	if err := d.Install(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/api2/json/nodes/pve01/certificates/custom" {
		t.Fatalf("path %s", got.URL.Path)
	}
	if got.Header.Get("Authorization") != "PVEAPIToken=certpush@pve!deploy=s3cret" {
		t.Fatalf("auth header %q", got.Header.Get("Authorization"))
	}
	if form["certificates"][0] != string(input.FullChain()) || form["key"][0] != string(key) || form["restart"][0] != "1" || form["force"][0] != "1" {
		t.Fatal("unexpected upload form")
	}
}

func TestInstallNeedsKey(t *testing.T) {
	d, _ := New(Config{BaseURL: "https://pve:8006", Node: "pve01"})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C")}); err == nil {
		t.Fatal("expected error without key")
	}
}

func TestAddressDefaultsToAPIPort(t *testing.T) {
	d, _ := New(Config{BaseURL: "https://pve01.example.com", Node: "pve01"})
	if d.Address() != "pve01.example.com:8006" {
		t.Fatal(d.Address())
	}
}

func TestInstallReportsProxmoxErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errors":{"key":"fake: key unreadable"},"data":null}`))
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Node: "pve01", TokenID: "a", TokenSecret: "b", Insecure: true})
	leaf, key := testcert.SelfSigned("fixture.example.test")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "upload: HTTP 400") || strings.Contains(err.Error(), "fake: key unreadable") {
		t.Fatalf("want the status without Proxmox's message, got %v", err)
	}
}

func TestDefaultClientUsesProxyAndRefusesForeignRedirects(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the token and key followed a redirect to another host")
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Node: "pve01", TokenID: "a", TokenSecret: "b", Insecure: true})
	if tr, ok := d.client.Transport.(*http.Transport); !ok || tr.Proxy == nil {
		t.Fatal("the default client must honor HTTPS_PROXY")
	}
	leaf, key := testcert.SelfSigned("fixture.example.test")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil {
		t.Fatal("want an error for a redirect to another host")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv(EnvURL, "https://pve01:8006")
	t.Setenv(EnvNode, "pve01")
	t.Setenv(EnvTokenID, "certpush@pve!deploy")
	t.Setenv(EnvTokenSecret, "s")
	t.Setenv(EnvInsecure, "true")
	c, err := ConfigFromEnv()
	if err != nil || !c.Insecure || c.Node != "pve01" {
		t.Fatalf("%+v %v", c, err)
	}
	t.Setenv(EnvInsecure, "maybe")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("bad bool: want an error")
	}
	t.Setenv(EnvInsecure, "")
	t.Setenv(EnvNode, "")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), EnvNode) {
		t.Fatalf("missing node: %v", err)
	}
}

func TestPBS(t *testing.T) {
	var got *http.Request
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		if r.Header.Get("Authorization") != "PBSAPIToken=certpush@pbs!deploy:s3cret" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte("fake: token refused"))
			return
		}
		_ = r.ParseForm()
		_, _ = w.Write(syntheticReceipt("pbs", []byte(r.PostForm.Get("certificates"))))
	}))
	defer srv.Close()
	t.Setenv(EnvPBSURL, srv.URL)
	t.Setenv(EnvPBSTokenID, "certpush@pbs!deploy")
	t.Setenv(EnvPBSTokenSecret, "s3cret")
	t.Setenv(EnvPBSInsecure, "true")
	c, err := PBSConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "proxmoxbackup" {
		t.Fatalf("name %s", d.Name())
	}
	leaf, key := testcert.SelfSigned("fixture.example.test")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/api2/json/nodes/localhost/certificates/custom" {
		t.Fatalf("path %s", got.URL.Path)
	}
	// PBS answers some errors in plain text.
	d.cfg.TokenSecret = "wrong"
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "upload: HTTP 401") || strings.Contains(err.Error(), "invalid token") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("error %v", err)
	}
	d2, _ := New(Config{BaseURL: "https://pbs01", Node: "localhost", TokenID: "a", TokenSecret: "b", Product: "pbs"})
	if d2.Address() != "pbs01:8007" {
		t.Fatalf("address %s", d2.Address())
	}
	if _, err := New(Config{BaseURL: "https://x", Node: "n", Product: "pmg"}); err == nil {
		t.Fatal("unknown product accepted")
	}
	t.Setenv(EnvPBSTokenSecret, "")
	if _, err := PBSConfigFromEnv(); err == nil {
		t.Fatal("missing secret accepted")
	}
}

// HTTP 401 and 403, the commonest first mistakes, come with a fixed hint
// that needs nothing from the device.
func TestAuthErrorsHaveHint(t *testing.T) {
	for code, want := range map[int]string{401: "token was not accepted", 403: "lacks a right"} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"data":null,"message":"fake: device words 4a7b"}`))
		}))
		d, _ := New(Config{BaseURL: srv.URL, Node: "pve", TokenID: "u@pve!t", TokenSecret: "s", Insecure: true})
		leaf, key := testcert.SelfSigned("fixture.example.test")
		err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "4a7b") {
			t.Fatalf("%d: got %v", code, err)
		}
	}
}
