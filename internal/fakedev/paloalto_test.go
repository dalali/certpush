package fakedev

import (
	"bytes"
	"crypto/tls"
	"encoding/xml"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

// panClient talks to the fake the way the XML API docs do it.
type panClient struct {
	t    *testing.T
	e    *Fake
	http *http.Client
}

type panAnswer struct {
	Status string `xml:"status,attr"`
	Code   string `xml:"code,attr"`
	Msg    string `xml:",innerxml"`
	http   int
}

func newPanClient(t *testing.T, o Options) panClient {
	t.Helper()
	o.RestartTime = 10 * time.Millisecond
	e, err := Start("paloalto", o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return panClient{t, e, &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}} //nolint:gosec // factory certificate
}

func (c panClient) send(req *http.Request) panAnswer {
	c.t.Helper()
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	a := panAnswer{http: resp.StatusCode}
	if err := xml.Unmarshal(b, &a); err != nil {
		c.t.Fatalf("not XML: %v\n%s", err, b)
	}
	return a
}

func (c panClient) call(kv ...string) panAnswer {
	c.t.Helper()
	q := url.Values{"key": {panKey}}
	for i := 0; i < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	req, _ := http.NewRequest(http.MethodGet, c.e.URL()+"/api/?"+q.Encode(), nil)
	return c.send(req)
}

func (c panClient) upload(file []byte, kv ...string) panAnswer {
	c.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	f, _ := mw.CreateFormFile("file", "c.pem")
	_, _ = f.Write(file)
	mw.Close()
	q := url.Values{"key": {panKey}, "type": {"import"}, "format": {"pem"}}
	for i := 0; i < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	req, _ := http.NewRequest(http.MethodPost, c.e.URL()+"/api/?"+q.Encode(), &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return c.send(req)
}

func TestPaloAltoAnswers(t *testing.T) {
	c := newPanClient(t, Options{})
	leaf, ica, key := testcert.Issued(true, "fw01.example.com")
	profile := "/config/shared/ssl-tls-service-profile/entry[@name='x']"
	for _, s := range []struct {
		what       string
		got        panAnswer
		http       int
		code, want string
	}{
		{"keygen", c.call("type", "keygen", "user", panUser, "password", panPassword), 200, "", "<key>" + panKey + "</key>"},
		{"keygen, wrong password", c.call("type", "keygen", "user", panUser, "password", "x"), 403, "403", "refused"},
		{"wrong key", c.call("type", "version", "key", "x"), 403, "403", "refused"},
		{"no type", c.call(), 200, "400", "unknown type"},
		{"nothing to commit", c.call("type", "commit", "cmd", "<commit></commit>"), 200, "19", "no changes to commit"},
		{"broken command", c.call("type", "commit", "cmd", "<commit>"), 200, "18", "not readable XML"},
		{"unknown job", c.call("type", "op", "cmd", "<show><jobs><id>99</id></jobs></show>"), 200, "", "no job 99"},
		{"unknown xpath", c.call("type", "config", "action", "set", "xpath", "/config/shared/x", "element", "<a/>"), 200, "6", "unknown path"},
		{"Panorama's xpath on a firewall", c.call("type", "config", "action", "set", "xpath", strings.Replace(profile, "shared", "panorama", 1), "element", "<certificate>factory</certificate>"), 200, "6", "unknown path"},
		{"missing certificate", c.call("type", "config", "action", "set", "xpath", profile, "element", "<certificate>nope</certificate>"), 200, "12", "there is no certificate nope"},
		{"profile that isn't there", c.call("type", "config", "action", "get", "xpath", profile), 200, "7", "<result/>"},
		{"set", c.call("type", "config", "action", "set", "xpath", profile, "element", "<certificate>factory</certificate>"), 200, "20", "fake: done"},
		{"get", c.call("type", "config", "action", "get", "xpath", profile), 200, "19", "<certificate>factory</certificate>"},
		{"delete", c.call("type", "config", "action", "delete", "xpath", profile), 200, "17", "only knows"},
		{"key in the clear", c.upload(append(leaf, key...), "category", "keypair", "certificate-name", "a", "passphrase", "p"), 200, "", "not encrypted"},
		{"passphrase too long", c.upload(append(leaf, key...), "category", "keypair", "certificate-name", "a", "passphrase", strings.Repeat("p", 32)), 200, "", "fewer than 32 characters"},
		{"no passphrase", c.upload(append(leaf, key...), "category", "keypair", "certificate-name", "a"), 200, "", "passphrase is required"},
		{"no key", c.upload(leaf, "category", "keypair", "certificate-name", "a", "passphrase", "p"), 200, "", "No private key"},
		{"no certificate", c.upload(key, "category", "keypair", "certificate-name", "a", "passphrase", "p"), 200, "", "no readable certificate"},
		{"PKCS #12", c.upload(leaf, "category", "certificate", "certificate-name", "a", "format", "pkcs12"), 200, "400", "format=pem"},
		{"bad name", c.upload(leaf, "category", "certificate", "certificate-name", "a/b"), 200, "", "letters, digits"},
		{"name of 64", c.upload(leaf, "category", "certificate", "certificate-name", strings.Repeat("a", 64)), 200, "", "1 to 63"},
		{"certificate alone", c.upload(append(leaf, ica...), "category", "certificate", "certificate-name", "a"), 200, "", "fake: took a"},
	} {
		if s.got.http != s.http || s.got.Code != s.code || !strings.Contains(s.got.Msg, s.want) {
			t.Errorf("%s: HTTP %d code %q %s", s.what, s.got.http, s.got.Code, s.got.Msg)
		}
		ok := s.code == "19" || s.code == "20" || s.code == "7" || (s.code == "" && (strings.Contains(s.want, "fake: took") || strings.Contains(s.want, "<key>")))
		if (s.got.Status == "success") != ok {
			t.Errorf("%s: status %q", s.what, s.got.Status)
		}
	}
}

func TestPaloAltoCommitJob(t *testing.T) {
	c := newPanClient(t, Options{JobTime: time.Hour, Variant: "panorama"})
	leaf, _, _ := testcert.Issued(true, "pano.example.com")
	if a := c.upload(leaf, "category", "certificate", "certificate-name", strings.Repeat("a", 32)); a.Status != "error" {
		t.Error("Panorama took a name of 32 characters")
	}
	if a := c.upload(leaf, "category", "certificate", "certificate-name", "a"); a.Status != "success" {
		t.Fatal(a.Msg)
	}
	if a := c.call("type", "commit", "cmd", "<commit></commit>"); !strings.Contains(a.Msg, "job 2 started") || !strings.Contains(a.Msg, "<job>2</job>") {
		t.Fatal(a.Msg)
	}
	poll := func() string { return c.call("type", "op", "cmd", "<show><jobs><id>2</id></jobs></show>").Msg }
	if a := poll(); !strings.Contains(a, "<status>ACT</status><result>PEND</result>") {
		t.Fatal(a)
	}
	// Advance only after the test has observed ACT, independent of scheduling.
	p := c.e.model.(*paloAlto)
	p.mu.Lock()
	p.jobs[2].done = time.Now()
	p.mu.Unlock()
	if a := poll(); !strings.Contains(a, "<status>FIN</status><result>OK</result><progress>100</progress>") {
		t.Fatal(a)
	}
	if a := c.call("type", "commit", "cmd", "<commit></commit>"); !strings.Contains(a.Msg, "no changes to commit") {
		t.Fatal(a.Msg)
	}
}
