package httpx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientRefusesCrossHostRedirect(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer other.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/upload", http.StatusTemporaryRedirect)
	}))
	defer first.Close()

	req, _ := http.NewRequest(http.MethodPost, first.URL+"/upload", strings.NewReader("PRIVATE KEY"))
	req.Header.Set("X-API-Key", "secret")
	_, err := Do(Client(false), req)
	if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("want refused redirect, got %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("second host got %d requests", n)
	}
}

func TestClientFollowsSameHostRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/new", http.StatusFound)
			return
		}
		io.WriteString(w, "ok "+r.URL.Path)
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/old", nil)
	b, err := Do(Client(false), req)
	if err != nil || string(b) != "ok /new" {
		t.Fatalf("got %q, %v", b, err)
	}
}

func TestSameHostRedirectsKeepsTimeoutAndChains(t *testing.T) {
	called := false
	c := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		called = true
		return http.ErrUseLastResponse
	}}
	cc := SameHostRedirects(c)
	if cc.Timeout != time.Second || c.CheckRedirect == nil {
		t.Fatal("copy lost settings or changed the original")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer srv.Close()
	resp, err := cc.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !called || resp.StatusCode != http.StatusFound {
		t.Fatalf("previous CheckRedirect not used: called=%v status=%d", called, resp.StatusCode)
	}
}

func TestStatusErrorTruncates(t *testing.T) {
	e := &StatusError{Code: 500, Body: "  " + strings.Repeat("no ", 140) + "\n"}
	msg := e.Error()
	if !strings.HasPrefix(msg, "HTTP 500: no no") || !strings.HasSuffix(msg, "...") || len(msg) != len("HTTP 500: ")+300 {
		t.Fatalf("bad message (%d): %q", len(msg), msg)
	}
	if got := (&StatusError{Code: 404, Body: " \n"}).Error(); got != "HTTP 404" {
		t.Fatalf("got %q", got)
	}
	if got := (&StatusError{Code: 403, Body: "denied"}).Error(); got != "HTTP 403: denied" {
		t.Fatalf("got %q", got)
	}
}

func TestJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" || r.Header.Get("X-Token") != "t" {
				http.Error(w, "bad headers", 400)
				return
			}
			b, _ := io.ReadAll(r.Body)
			w.Write(b)
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/garbage":
			io.WriteString(w, "<html>")
		default:
			http.Error(w, `{"error":"nope"}`, http.StatusForbidden)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	c := Client(false)

	var out struct{ Name string }
	if err := JSON(ctx, c, "POST", srv.URL+"/echo", map[string]string{"X-Token": "t"}, map[string]string{"name": "cert1"}, &out); err != nil || out.Name != "cert1" {
		t.Fatalf("echo: %+v %v", out, err)
	}
	if err := JSON(ctx, c, "DELETE", srv.URL+"/empty", nil, nil, &out); err != nil {
		t.Fatalf("empty body: %v", err)
	}
	if err := JSON(ctx, c, "GET", srv.URL+"/garbage", nil, nil, &out); err == nil || !strings.Contains(err.Error(), "unexpected answer from /garbage") {
		t.Fatalf("garbage: %v", err)
	}
	err := JSON(ctx, c, "GET", srv.URL+"/denied", nil, nil, &out)
	se, ok := err.(*StatusError)
	if !ok || se.Code != http.StatusForbidden || !strings.Contains(se.Body, "nope") {
		t.Fatalf("denied: %#v", err)
	}
}

func TestParseBaseAndHostPort(t *testing.T) {
	u, err := ParseBase("x", "https://nas:5001/")
	if err != nil || u.Host != "nas:5001" || u.Path != "" {
		t.Fatalf("%v %v", u, err)
	}
	if HostPort(u, "443") != "nas:5001" {
		t.Fatal("port kept")
	}
	u, _ = ParseBase("x", "https://nas")
	if HostPort(u, "443") != "nas:443" {
		t.Fatal("default port")
	}
	if _, err := ParseBase("x", "nas01"); err == nil {
		t.Fatal("want error for URL without scheme")
	}
}

func TestConnectionDropped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}))
	defer srv.Close()
	err := JSON(context.Background(), &http.Client{Transport: &http.Transport{Proxy: nil}}, http.MethodPost, srv.URL, nil, map[string]string{}, nil)
	if err == nil || !ConnectionDropped(err) {
		t.Fatalf("dropped connection: %v", err)
	}
	if ConnectionDropped(&StatusError{Code: 500}) || ConnectionDropped(errors.New("x")) {
		t.Fatal("other errors count as dropped")
	}
}

// A device that echoes certificate or key material, or sends control
// characters, gets neither into the error.
func TestStatusErrorShortensDeviceText(t *testing.T) {
	e := &StatusError{Code: 400, Body: "bad key -----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n\x1b[2Jnext"}
	got := e.Error()
	if strings.Contains(got, "PRIVATE KEY") || strings.Contains(got, "MIIE") || strings.ContainsAny(got, "\n\x1b") {
		t.Fatalf("error carries device material: %q", got)
	}
	if !strings.HasPrefix(got, "HTTP 400: bad key [PEM removed]") {
		t.Fatalf("got %q", got)
	}
}
