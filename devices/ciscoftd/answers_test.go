package ciscoftd

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
)

// says is a hook that gives one request a fixed answer: a status code, or
// JSON.
func says(request, answer string) func(http.ResponseWriter, string, string, map[string]any) bool {
	return func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
		if method+" "+path != request {
			return false
		}
		if code, err := strconv.Atoi(answer); err == nil {
			w.WriteHeader(code)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answer)
		return true
	}
}

// changes are the requests to f that can change the firewall, in order:
// everything but reading, and opening and closing the session.
func changes(f *fdm) []string {
	var sent []string
	for _, call := range f.calls {
		if !strings.HasPrefix(call, "GET ") && call != "POST /fdm/token" {
			sent = append(sent, call)
		}
	}
	return sent
}

// issuerName is the name that certpush gives the first issuer of c.
func issuerName(c certpush.Certificate) string {
	b, _ := pem.Decode(c.ChainPEM)
	sum := sha256.Sum256(b.Bytes)
	return "certpush-ca-" + strings.ToUpper(hex.EncodeToString(sum[:6]))
}

func TestAnswersWithoutWhatTheRunNeeds(t *testing.T) {
	c := certificate(t)
	const internal, external = "GET /object/internalcertificates", "GET /object/externalcacertificates"
	one := func(item string) string { return `{"items":[` + item + `],"paging":{"count":1,"offset":0}}` }
	for name, tc := range map[string]struct {
		request, answer string
		want            string
		unknown         bool // something may be staged
	}{
		"the setting without an id":        {"GET /devicesettings/default/webuicertificates", one(`{"version":"w1"}`), "no usable id; nothing changed", false},
		"its object without an id":         {internal, one(`{"name":"` + newName + `"}`), "no usable id; nothing changed", false},
		"an issuer without an id":          {external, one(`{"name":"` + issuerName(c) + `"}`), "no usable id; no deployment", false},
		"another object was made":          {"POST /object/internalcertificates", `{"id":"x1","name":"other"}`, "names a different object", true},
		"another issuer was made":          {"POST /object/externalcacertificates", `{"id":"x1","name":"other"}`, "names a different object", true},
		"an issuer without an id was made": {"POST /object/externalcacertificates", `{"name":"other"}`, "has no id", true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFDM()
			f.hook = says(tc.request, tc.answer)
			err := dev(t, f, nil).Install(t.Context(), c)
			if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Errorf("got %v", err)
			}
			if f.deploys != 0 || f.deployed != "d1" {
				t.Errorf("%d deployments, %s in use", f.deploys, f.deployed)
			}
			if sent := changes(f); strings.Contains(tc.want, "nothing changed") && len(sent) != 0 {
				t.Errorf("sent %v", sent)
			}
		})
	}
	// The list doesn't show its certificate, and asking for it fails.
	f := newFDM()
	f.internal["mine"] = map[string]any{"id": "mine", "name": newName, "version": "v1", "type": "internalcertificate"}
	f.hook = says("GET /object/internalcertificates/mine", "500")
	if err := dev(t, f, nil).Install(t.Context(), c); err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || f.deploys != 0 || len(f.internal) != 2 {
		t.Errorf("%d deployments, %d objects: %v", f.deploys, len(f.internal), err)
	}
}

// Nothing shows that the object in use is this certificate, so its trust
// chain stays as it is, even with every issuer there.
func TestUnprovenObjectKeepsItsChainWithTheIssuerThere(t *testing.T) {
	c := certificate(t)
	f := newFDM()
	f.internal["mine"] = map[string]any{"id": "mine", "name": newName, "version": "v1", "type": "internalcertificate"}
	f.web["certificate"] = map[string]any{"id": "mine", "name": newName, "type": "internalcertificate"}
	f.external["ca1"] = map[string]any{"id": "ca1", "name": issuerName(c), "version": "v1", "type": "externalcacertificate"}
	f.hook = f.hide
	err := dev(t, f, nil).Install(t.Context(), c)
	if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "won't change its trust chain") || f.deploys != 0 {
		t.Errorf("%d deployments: %v", f.deploys, err)
	}
	if sent := changes(f); len(sent) != 0 {
		t.Errorf("sent %v", sent)
	}
}

// A list counts as read only when its pages fit together.
func TestWhichPagesMakeAList(t *testing.T) {
	page := func(count, offset int, items string) string {
		return `{"items":[` + items + `],"paging":{"count":` + strconv.Itoa(count) + `,"offset":` + strconv.Itoa(offset) + `}}`
	}
	for name, tc := range map[string]struct {
		pages []string
		want  int // entries, or -1
	}{
		"one page":             {[]string{page(1, 0, `{"id":"a"}`)}, 1},
		"none":                 {[]string{page(0, 0, "")}, 0},
		"two pages":            {[]string{page(2, 0, `{"id":"a"}`), page(2, 1, `{"id":"b"}`)}, 2},
		"without ids":          {[]string{page(2, 0, `{"name":"a"}`), page(2, 1, `{"name":"b"}`)}, 2},
		"the total changes":    {[]string{page(2, 0, `{"id":"a"}`), page(3, 1, `{"id":"b"}`)}, -1},
		"more than the total":  {[]string{page(1, 0, `{"id":"a"},{"id":"b"}`)}, -1},
		"an empty second page": {[]string{page(2, 0, `{"id":"a"}`), page(2, 1, "")}, -1},
		"another offset":       {[]string{page(2, 0, `{"id":"a"}`), page(2, 0, `{"id":"b"}`)}, -1},
		"the same page again":  {[]string{page(2, 0, `{"id":"a"}`), page(2, 1, `{"id":"a"}`)}, -1},
		"an entry twice":       {[]string{page(2, 0, `{"id":"a","name":"x"}`), page(2, 1, `{"id":"a","name":"y"}`)}, -1},
		"no count":             {[]string{`{"items":[],"paging":{"offset":0}}`}, -1},
		"no items":             {[]string{`{"paging":{"count":0,"offset":0}}`}, -1},
		"items that are text":  {[]string{`{"items":"a","paging":{"count":1,"offset":0}}`}, -1},
	} {
		t.Run(name, func(t *testing.T) {
			n := 0
			d := dev(t, newFDM(), func(c *Config) {
				c.HTTPClient = &http.Client{Transport: fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
					n++
					return ftdResponse(r, 200, tc.pages[min(n, len(tc.pages))-1]), nil
				})}
			})
			got, err := list[certObject](t.Context(), &session{d: d, token: "tok"}, "/object/internalcertificates")
			if tc.want >= 0 && (err != nil || len(got) != tc.want) || tc.want < 0 && !errors.Is(err, errListUnconfirmed) {
				t.Errorf("%d entries: %v", len(got), err)
			}
		})
	}
	if got := resourceName("/object/other/private-id"); got != "FDM resource" {
		t.Errorf("an unknown path is called %q", got)
	}
}

// Cancelled right after FDM took a deletion, the run has its certificate in
// use, and says that the clean-up isn't finished.
func TestCancelledAfterTheDeletion(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := newFDM()
	old := earlier(t, "old")
	f.internal["old"] = old
	d := dev(t, f, func(c *Config) {
		base := c.HTTPClient.Transport
		c.HTTPClient = &http.Client{Transport: fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
			resp, err := base.RoundTrip(r)
			if err != nil || r.Method != http.MethodDelete {
				return resp, err
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(data))
			cancel()
			return resp, err
		})}
	})
	err := d.Install(ctx, certificate(t))
	if !errors.Is(err, certpush.ErrInstallCleanupIncomplete) || f.deploys != 1 || f.internal["old"] != nil {
		t.Errorf("%d deployments: %v", f.deploys, err)
	}
	// It was sent once, and nothing after it.
	sent := changes(f)
	if n := strings.Count(strings.Join(sent, "\n"), "DELETE "); n != 1 || sent[len(sent)-1] != "DELETE /object/internalcertificates/old" {
		t.Errorf("sent %v", sent)
	}
}

// An earlier object whose certificate can't be read stays.
func TestCleanupKeepsWhatItCantRead(t *testing.T) {
	f := newFDM()
	old := earlier(t, "old")
	delete(old, "cert")
	f.internal["old"] = old
	f.hook = says("GET /object/internalcertificates/old", "500")
	if err := dev(t, f, nil).Install(t.Context(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	if f.internal["old"] == nil || f.deploys != 1 || strings.Contains(strings.Join(changes(f), "\n"), "DELETE ") {
		t.Errorf("%d deployments, old object there: %t", f.deploys, f.internal["old"] != nil)
	}
}

func TestKeysForTheObject(t *testing.T) {
	if _, err := traditionalKeyPEM([]byte("x")); err == nil {
		t.Error("text is a key")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := traditionalKeyPEM(der); err == nil || !strings.Contains(err.Error(), "unsupported private key type") {
		t.Errorf("a key that no certificate has: %v", err)
	}
}

func TestCausesKeepTheirKind(t *testing.T) {
	err := safeCause(safeRedirectRefusal{})
	var r devmsg.RedirectRefuser
	if !errors.As(err, &r) || !r.RedirectRefused() || err.Error() != devmsg.Safe(err) {
		t.Errorf("a refused redirect became %v", err)
	}
	var n net.Error
	if err := safeCause(&net.DNSError{Err: "private", IsTimeout: true}); !errors.As(err, &n) || !n.Timeout() || strings.Contains(err.Error(), "private") {
		t.Errorf("a timeout became %v", err)
	}
	refusal := deploymentRefused{"failed"}
	var refused interface{ DeviceRefused() }
	if !errors.As(error(refusal), &refused) || refusal.SafeError() != refusal.Error() {
		t.Errorf("a refused deployment reads as %q", refusal.SafeError())
	}
}
