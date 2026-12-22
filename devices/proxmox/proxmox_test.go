package proxmox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dalali/certpush"
)

func TestInstallPostsCertAndKey(t *testing.T) {
	var got *http.Request
	var form map[string][]string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		_ = r.ParseForm()
		form = r.PostForm
		_, _ = w.Write([]byte(`{"data":null}`))
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Node: "pve01", TokenID: "certpush@pve!deploy", TokenSecret: "s3cret", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n"), ChainPEM: []byte("CHAIN\n"), KeyPEM: []byte("KEY\n")}); err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/api2/json/nodes/pve01/certificates/custom" {
		t.Fatalf("path %s", got.URL.Path)
	}
	if got.Header.Get("Authorization") != "PVEAPIToken=certpush@pve!deploy=s3cret" {
		t.Fatalf("auth header %q", got.Header.Get("Authorization"))
	}
	if form["certificates"][0] != "CERT\nCHAIN\n" || form["key"][0] != "KEY\n" || form["restart"][0] != "1" || form["force"][0] != "1" {
		t.Fatalf("form %v", form)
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
