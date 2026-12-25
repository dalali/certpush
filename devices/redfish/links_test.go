package redfish

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A BMC on https that redirects to plain http on the same host must not get
// the login sent again in the clear.
func TestRedirectToPlainHTTPRefused(t *testing.T) {
	var got atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			got.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer tlsSrv.Close()
	d, err := New(Config{BaseURL: tlsSrv.URL, Username: "root", Password: "pw", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.do(context.Background(), http.MethodGet, "/redfish/v1", nil, nil); err == nil {
		t.Fatal("a redirect to http must be refused")
	}
	if got.Load() != 0 {
		t.Fatal("the login was sent over plain http")
	}
}

// A caller's own client gets the same rule.
func TestCallerClientRefusesRedirectToOtherHost(t *testing.T) {
	var got atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Add(1)
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "root", Password: "pw", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.do(context.Background(), http.MethodGet, "/redfish/v1", nil, nil); err == nil || got.Load() != 0 {
		t.Fatalf("redirect to another host: err %v, requests there %d; want refused, none", err, got.Load())
	}
}

// Links the BMC returns are paths on the BMC itself; anything else would
// send the login elsewhere.
func TestLinksMustBePathsOnTheBMC(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "root", Password: "pw", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{"@evil.example/redfish/v1", "//evil.example/x", "redfish/v1", "https://evil.example/x", ""} {
		err := d.do(context.Background(), http.MethodGet, link, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "link") {
			t.Errorf("link %q: want a refusal, got %v", link, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests went out for bad links", hits.Load())
	}
	if err := d.do(context.Background(), http.MethodGet, "/redfish/v1/Managers", nil, nil); err != nil {
		t.Fatalf("a normal path: %v", err)
	}
}
