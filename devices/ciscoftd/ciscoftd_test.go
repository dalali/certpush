package ciscoftd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/ciscocli"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// fdm is a fake FDM REST API. Paths, bodies and states follow the FTD REST
// API reference (addInternalCertificate, editWebUICertificate,
// addDeployment) and the API spec shipped with Cisco's FTD Ansible
// collection: token grant at /fdm/token, list answers {"items", "paging"},
// version checks on PUT, 422 when deleting an object in use, and deployment
// states QUEUED, DEPLOYING, DEPLOYED, DEPLOY_FAILED, DEPLOY_TIMEOUT with
// endTime -1 until the job ends.
type fdm struct {
	mu         sync.Mutex
	internal   map[string]map[string]any
	external   map[string]map[string]any
	web        map[string]any
	pending    []map[string]string
	deployed   string // certificate id the web server serves
	deploys    int
	jobs       map[string]int
	failState  string
	holdDeploy bool
	n          int
	calls      []string
	// lastKey is the privateKey of the last internal certificate upload.
	lastKey string
	// onUpload and afterDeploy simulate an administrator staging changes
	// in FDM while certpush runs.
	onUpload        func()
	afterDeploy     func()
	staleChainReads int
	// hook answers a request in place of the fake when it returns true.
	hook func(w http.ResponseWriter, method, path string, body map[string]any) bool
}

func newFDM() *fdm {
	f := &fdm{internal: map[string]map[string]any{}, external: map[string]map[string]any{}, jobs: map[string]int{}}
	f.internal["d1"] = map[string]any{"id": "d1", "name": "DefaultWebserverCertificate", "version": "v1", "type": "internalcertificate", "isSystemDefined": true}
	f.web = map[string]any{"id": "web1", "version": "w1", "name": "WebUICertificate", "type": "webuicertificate",
		"certificate": map[string]any{"id": "d1", "name": "DefaultWebserverCertificate", "type": "internalcertificate"}}
	f.deployed = "d1"
	return f
}

func (f *fdm) id() string { f.n++; return fmt.Sprintf("obj%d", f.n) }

func items(list []any) map[string]any {
	if list == nil {
		list = []any{}
	}
	return map[string]any{"items": list, "paging": map[string]any{"prev": []string{}, "next": []string{}, "limit": 100, "offset": 0, "count": len(list), "pages": 1}}
}

func (f *fdm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/api/fdm/latest")
	f.calls = append(f.calls, r.Method+" "+p)
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if v != nil {
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	if f.hook != nil && f.hook(w, r.Method, p, body) {
		return
	}
	if p == "/fdm/token" {
		switch body["grant_type"] {
		case "password":
			if body["username"] != "admin" || body["password"] != "pw" {
				reply(400, map[string]any{"message": "fake: login refused"})
				return
			}
			reply(200, map[string]any{"access_token": "tok", "refresh_token": "ref", "expires_in": 1800, "token_type": "Bearer"})
		case "revoke_token":
			reply(200, map[string]any{})
		default:
			reply(400, nil)
		}
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		reply(401, nil)
		return
	}
	switch {
	case r.Method == "GET" && p == "/operational/pendingchanges":
		var l []any
		for _, d := range f.pending {
			l = append(l, map[string]any{"entityId": d["id"], "entityName": d["name"], "entityType": d["type"], "type": "BaseEntityDiff"})
		}
		reply(200, items(l))
	case r.Method == "GET" && p == "/object/internalcertificates":
		var l []any
		for _, o := range f.internal {
			l = append(l, o)
		}
		reply(200, items(l))
	case r.Method == "POST" && p == "/object/internalcertificates":
		if body["certType"] != "UPLOAD" || body["type"] != "internalcertificate" || body["name"] == nil {
			reply(422, map[string]any{"error": map[string]any{"messages": []any{map[string]any{"description": "fake: bad body"}}}})
			return
		}
		if blk, _ := pem.Decode([]byte(body["cert"].(string))); blk == nil || blk.Type != "CERTIFICATE" {
			reply(422, nil)
			return
		}
		key := body["privateKey"].(string)
		if !strings.Contains(key, "PRIVATE KEY") || strings.Contains(key, "ENCRYPTED") {
			reply(422, map[string]any{"message": "fake: key must not be encrypted"})
			return
		}
		f.lastKey = key
		if f.onUpload != nil {
			f.onUpload()
		}
		id := f.id()
		o := map[string]any{"id": id, "name": body["name"], "version": "v" + id, "type": "internalcertificate", "certType": "UPLOAD", "cert": body["cert"]}
		f.internal[id] = o
		f.pending = append(f.pending, map[string]string{"id": id, "name": body["name"].(string), "type": "internalcertificate"})
		reply(200, o)
	case r.Method == "DELETE" && strings.HasPrefix(p, "/object/internalcertificates/"):
		id := strings.TrimPrefix(p, "/object/internalcertificates/")
		if f.web["certificate"].(map[string]any)["id"] == id || f.internal[id]["isSystemDefined"] == true {
			reply(422, map[string]any{"message": "fake: object in use"})
			return
		}
		f.pending = append(f.pending, map[string]string{"id": id, "name": f.internal[id]["name"].(string), "type": "internalcertificate"})
		delete(f.internal, id)
		reply(204, nil)
	case r.Method == "GET" && p == "/object/externalcacertificates":
		var l []any
		for _, o := range f.external {
			l = append(l, o)
		}
		reply(200, items(l))
	case r.Method == "POST" && p == "/object/externalcacertificates":
		id := f.id()
		o := map[string]any{"id": id, "name": body["name"], "version": "v" + id, "type": "externalcacertificate"}
		f.external[id] = o
		f.pending = append(f.pending, map[string]string{"id": id, "name": body["name"].(string), "type": "externalcacertificate"})
		reply(200, o)
	case r.Method == "GET" && p == "/devicesettings/default/webuicertificates":
		if f.staleChainReads > 0 {
			f.staleChainReads--
			old := make(map[string]any, len(f.web))
			for k, v := range f.web {
				old[k] = v
			}
			old["trustChain"] = []any{}
			reply(200, items([]any{old}))
			return
		}
		reply(200, items([]any{f.web}))
	case r.Method == "PUT" && p == "/devicesettings/default/webuicertificates/web1":
		if body["version"] != f.web["version"] || body["type"] != "webuicertificate" {
			reply(422, map[string]any{"message": "fake: stale version"})
			return
		}
		c, _ := body["certificate"].(map[string]any)
		if c == nil || f.internal[fmt.Sprint(c["id"])] == nil {
			reply(422, map[string]any{"message": "fake: no such certificate"})
			return
		}
		f.web = body
		f.web["version"] = fmt.Sprintf("w%d", f.n+100)
		f.pending = append(f.pending, map[string]string{"id": "web1", "name": "WebUICertificate", "type": "webuicertificate"})
		reply(200, f.web)
	case r.Method == "POST" && p == "/operational/deploy":
		f.deploys++
		id := fmt.Sprintf("job%d", f.deploys)
		f.jobs[id] = 0
		reply(200, map[string]any{"id": id, "state": "QUEUED", "endTime": -1, "type": "deploymentstatus"})
	case r.Method == "GET" && strings.HasPrefix(p, "/operational/deploy/"):
		id := strings.TrimPrefix(p, "/operational/deploy/")
		f.jobs[id]++
		if f.jobs[id] < 2 || f.holdDeploy {
			reply(200, map[string]any{"id": id, "state": "DEPLOYING", "endTime": -1})
			return
		}
		if f.failState != "" {
			reply(200, map[string]any{"id": id, "state": f.failState, "endTime": 1700000000000, "statusMessage": "fake: deploy failed", "cliErrorMessage": "fake: certificate refused"})
			return
		}
		f.pending = nil
		f.deployed = f.web["certificate"].(map[string]any)["id"].(string)
		if f.afterDeploy != nil {
			f.afterDeploy()
			f.afterDeploy = nil
		}
		reply(200, map[string]any{"id": id, "state": "DEPLOYED", "endTime": 1700000000000})
	default:
		reply(404, map[string]any{"message": "fake: no such path " + p})
	}
}

func certificate(t *testing.T) certpush.Certificate {
	t.Helper()
	return certificateChain(t, false)
}

func certificateChain(t *testing.T, includeRoot bool) certpush.Certificate {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "Test R1"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	issuer, issuerKey := ca, caKey
	var rootDER []byte
	if includeRoot {
		root := *ca
		root.SerialNumber = big.NewInt(8)
		root.Subject = pkix.Name{CommonName: "Test Root"}
		var err error
		issuerKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rootDER, err = x509.CreateCertificate(rand.Reader, &root, &root, &issuerKey.PublicKey, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		issuer = &root
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, issuer, &caKey.PublicKey, issuerKey)
	ca, _ = x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: new(big.Int).SetBytes([]byte{0x04, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45}),
		Subject: pkix.Name{CommonName: "ftd.example.com"}, DNSNames: []string{"ftd.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Date(2027, 5, 11, 0, 0, 0, 0, time.UTC)}
	der, _ := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	kder, _ := x509.MarshalECPrivateKey(key)
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if includeRoot {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
	}
	return certpush.Certificate{
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		ChainPEM: chain,
		KeyPEM:   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}),
	}
}

const newName = "certpush-20270511-EF012345"

func dev(t *testing.T, f *fdm, mod func(*Config)) *Device {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	c := Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: srv.Client(), pollEvery: time.Millisecond}
	if mod != nil {
		mod(&c)
	}
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	// The fake exposes FDM state; tests that exercise HTTPS cleanup
	// decisions replace this with a controlled observation.
	d.confirmHTTPS = func(context.Context, []byte) error { return nil }
	d.servedLeaf = func(context.Context) (*x509.Certificate, error) { return f.serves() }
	return d
}

// serves is the certificate the fake's web server was last deployed with.
func (f *fdm) serves() (*x509.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	crt, _ := f.internal[f.deployed]["cert"].(string)
	return certpush.LeafFromPEM([]byte(crt))
}

// hide makes FDM show no certificate for any object, as a real one may.
func (f *fdm) hide(w http.ResponseWriter, method, path string, _ map[string]any) bool {
	id, one := strings.CutPrefix(path, "/object/internalcertificates")
	if method != http.MethodGet || !one {
		return false
	}
	bare := func(o map[string]any) map[string]any {
		o = maps.Clone(o)
		delete(o, "cert")
		return o
	}
	w.Header().Set("Content-Type", "application/json")
	if id != "" {
		_ = json.NewEncoder(w).Encode(bare(f.internal[id[1:]]))
		return true
	}
	var l []any
	for _, o := range f.internal {
		l = append(l, bare(o))
	}
	_ = json.NewEncoder(w).Encode(items(l))
	return true
}

func (f *fdm) idOf(name string) string {
	for id, o := range f.internal {
		if o["name"] == name {
			return id
		}
	}
	return ""
}

func TestFirstInstallAndRenewal(t *testing.T) {
	f := newFDM()
	crt := certificate(t)
	if err := dev(t, f, nil).Install(context.Background(), crt); err != nil {
		t.Fatal(err)
	}
	id := f.idOf(newName)
	if id == "" || f.deployed != id || f.deploys != 1 {
		t.Fatalf("deployed %s (want %s), deploys %d", f.deployed, id, f.deploys)
	}
	tc, _ := f.web["trustChain"].([]any)
	if len(tc) != 1 || len(f.external) != 1 {
		t.Fatalf("trust chain %v external %v", tc, f.external)
	}
	if f.internal["d1"] == nil {
		t.Fatal("deleted the system certificate")
	}

	// Rerun with the same certificate: nothing to change, no deployment.
	if err := dev(t, f, nil).Install(context.Background(), crt); err != nil {
		t.Fatal(err)
	}
	if f.deploys != 1 {
		t.Fatalf("redeployed on a rerun: %d", f.deploys)
	}

	// Renewal: a new certificate object, deployed, then the old one deleted
	// and the deletion deployed.
	f.internal[id] = earlier(t, id)
	f.web["certificate"].(map[string]any)["name"] = f.internal[id]["name"]
	if err := dev(t, f, nil).Install(context.Background(), crt); err != nil {
		t.Fatal(err)
	}
	if f.internal[id] != nil {
		t.Fatal("old certificate object not deleted")
	}
	if f.deployed != f.idOf(newName) || f.deploys != 3 {
		t.Fatalf("deployed %s, deploys %d", f.deployed, f.deploys)
	}
	if len(f.external) != 1 {
		t.Fatal("intermediate uploaded twice")
	}
}

func TestTrustChainOrderDoesNotRedeploy(t *testing.T) {
	// The trustChain field is not ordered:
	// https://developer.cisco.com/docs/ftd-api-reference/latest/editwebuicertificate/
	f := newFDM()
	d := dev(t, f, func(c *Config) { c.KeepOld = true })
	cert := certificateChain(t, true)
	if err := d.Install(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	chain, _ := f.web["trustChain"].([]any)
	if len(chain) != 2 {
		f.mu.Unlock()
		t.Fatal("fixture did not install both issuers")
	}
	chain[0], chain[1] = chain[1], chain[0]
	f.calls = nil
	f.mu.Unlock()

	if err := d.Install(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deploys != 1 || len(f.pending) != 0 {
		t.Fatalf("same chain in a different order caused a deployment: %d", f.deploys)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "PUT ") {
			t.Fatal("same chain in a different order rewrote the web UI setting")
		}
	}
}

func TestSameChainDoesNotIgnoreDifferentMembers(t *testing.T) {
	want := []ref{{ID: "intermediate"}, {ID: "root"}}
	for _, got := range [][]ref{
		{{ID: "intermediate"}},
		{{ID: "intermediate"}, {ID: "other"}},
		{{ID: "intermediate"}, {ID: "intermediate"}},
	} {
		if sameChain(got, want) {
			t.Fatalf("different membership matched: %v", got)
		}
	}
}

func TestRefusesOtherPendingChanges(t *testing.T) {
	f := newFDM()
	f.pending = []map[string]string{{"id": "x", "name": "inside-net", "type": "networkobject"}}
	err := dev(t, f, nil).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "1 change(s) not made by certpush") || strings.Contains(err.Error(), "inside-net") {
		t.Fatalf("got %v", err)
	}
	if len(f.internal) != 1 || f.deploys != 0 {
		t.Fatal("changed the device")
	}
	if err := dev(t, f, func(c *Config) { c.AllowPending = true }).Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
}

func TestDeployFailure(t *testing.T) {
	f := newFDM()
	f.failState = "DEPLOY_FAILED"
	err := dev(t, f, nil).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "DEPLOY_FAILED") || strings.Contains(err.Error(), "fake: certificate refused") || strings.Contains(err.Error(), "fake: deploy failed") {
		t.Fatalf("got %v", err)
	}
	if f.deployed != "d1" {
		t.Fatal("serving changed after a failed deployment")
	}
	// Cisco DevNet FTD API, Deploying Configuration Changes: check
	// pending changes, start a deployment, then poll by the returned ID.
	// The earlier pending check must precede the initial certificate upload.
	firstPending, upload, lastPending, deploy, polls := -1, -1, -1, -1, 0
	for i, call := range f.calls {
		switch call {
		case "GET /operational/pendingchanges":
			if firstPending == -1 {
				firstPending = i
			}
			lastPending = i
		case "POST /object/internalcertificates":
			upload = i
		case "POST /operational/deploy":
			deploy = i
		case "GET /operational/deploy/job1":
			if deploy < 0 {
				t.Fatal("polled the deployment before it was started")
			}
			polls++
		}
	}
	if len(f.calls) < 2 || f.calls[0] != "POST /fdm/token" ||
		f.calls[len(f.calls)-1] != "POST /fdm/token" {
		t.Fatalf("expected token acquisition and disposal around the failed deployment: %v", f.calls)
	}
	if firstPending <= 0 || upload <= firstPending || lastPending <= upload ||
		deploy <= lastPending || f.deploys != 1 || polls != 2 || len(f.pending) == 0 {
		t.Fatalf("failed FDM deployment sequence: %v", f.calls)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "DELETE") {
			t.Fatal("deleted objects after a failed deployment")
		}
	}
}

func TestBadLogin(t *testing.T) {
	f := newFDM()
	err := dev(t, f, func(c *Config) { c.Password = "nope" }).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "log in") {
		t.Fatalf("got %v", err)
	}
}

func TestConfig(t *testing.T) {
	if _, err := New(Config{BaseURL: "ftd", Username: "a", Password: "b"}); err == nil {
		t.Error("URL without scheme accepted")
	}
	t.Setenv("CERTPUSH_CISCOFTD_URL", "https://ftd.example.com:8443")
	t.Setenv("CERTPUSH_CISCOFTD_USERNAME", "admin")
	t.Setenv("CERTPUSH_CISCOFTD_PASSWORD", "pw")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil || d.Address() != "ftd.example.com:8443" || c.APIVersion != "latest" {
		t.Fatalf("%v %v", err, c)
	}
}

// FDM deploys every staged change at once, so changes an administrator
// stages while certpush runs must stop the deployment, and must stop the
// clean-up deployment too.
func TestRefusesChangesStagedDuringTheRun(t *testing.T) {
	f := newFDM()
	f.onUpload = func() {
		f.pending = append(f.pending, map[string]string{"id": "x", "name": "outside-acl", "type": "accessrule"})
	}
	err := dev(t, f, nil).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "1 change(s) not made by certpush") || strings.Contains(err.Error(), "outside-acl") {
		t.Fatalf("got %v", err)
	}
	if f.deploys != 0 || f.deployed != "d1" {
		t.Fatalf("deployed someone else's change: deploys %d", f.deploys)
	}

	// Renewal where a change is staged right after certpush's deployment:
	// the old object is deleted but the deletion is not deployed.
	f = newFDM()
	crt := certificate(t)
	f.internal["old"] = earlier(t, "old")
	f.afterDeploy = func() {
		f.pending = append(f.pending, map[string]string{"id": "x", "name": "outside-acl", "type": "accessrule"})
	}
	if err := dev(t, f, nil).Install(context.Background(), crt); err != nil {
		t.Fatal(err)
	}
	if f.deploys != 1 {
		t.Fatalf("deploys %d: the clean-up deployed a change certpush did not make", f.deploys)
	}
}

// Cisco's FDM document (215850) shows the uploaded key as an unencrypted
// "-----BEGIN RSA PRIVATE KEY-----" block.
func TestKeyFormat(t *testing.T) {
	f := newFDM()
	if err := dev(t, f, nil).Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.lastKey, "-----BEGIN EC PRIVATE KEY-----") {
		t.Fatalf("ECDSA key sent as %.40q", f.lastKey)
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := traditionalKeyPEM(der)
	if err != nil || !strings.HasPrefix(got, "-----BEGIN RSA PRIVATE KEY-----") {
		t.Fatalf("RSA key written as %.40q (%v)", got, err)
	}
}

// The token request carries the password in its body, which Go resends on a
// 307 redirect; a redirect to another host must not be followed.
func TestNoCredentialsToAnotherHost(t *testing.T) {
	var leaked bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	d, err := New(Config{BaseURL: redir.URL, Username: "admin", Password: "pw", HTTPClient: redir.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certificate(t)); err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("got %v", err)
	}
	if leaked {
		t.Fatal("the login was sent to another host")
	}
}

// A client that doesn't trust the new certificate's CA can't read the
// deployment's end: that is said at once, not after the whole timeout.
func TestUntrustedNewCertificate(t *testing.T) {
	d := dev(t, newFDM(), func(c *Config) { c.HTTPClient = &http.Client{} })
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := d.whileRestarting(ctx, func(context.Context) error {
		_, err := d.client.Get(d.base.String())
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "trust its CA") || time.Since(start) > 30*time.Second {
		t.Fatalf("after %s: %v", time.Since(start), err)
	}
}

// hanging passes requests on, except those hang picks: they get no answer
// until their context ends, as when a web server accepts and stalls.
type hanging struct {
	next http.RoundTripper
	hang func(*http.Request) bool
}

func (h hanging) RoundTrip(r *http.Request) (*http.Response, error) {
	if h.hang(r) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	return h.next.RoundTrip(r)
}

// The timeouts hold for a read that never answers, not only between reads.
func TestHangingReadsEndAtTheTimeout(t *testing.T) {
	const job, web = "/operational/deploy/", "/webuicertificates"
	for _, c := range []struct {
		name, path string
		after      int // reads of path that are answered first
		pollEvery  time.Duration
		cancel     bool
		want       string
		is         error
	}{
		{name: "first poll", path: job, want: "deployment still unfinished after 200ms", is: context.DeadlineExceeded},
		{name: "later poll", path: job, after: 1, want: "deployment still DEPLOYING after 200ms", is: context.DeadlineExceeded},
		{name: "pause", path: job, after: 1, pollEvery: time.Hour, want: "deployment still DEPLOYING after 200ms"},
		{name: "read back", path: web, after: 1, want: "/webuicertificates", is: context.DeadlineExceeded},
		{name: "cancelled by the caller", path: job, cancel: true, want: "cancelled", is: context.Canceled},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads := 0
			d := dev(t, newFDM(), func(cfg *Config) {
				cfg.DeployTimeout, cfg.readBack = 200*time.Millisecond, 200*time.Millisecond
				if c.cancel {
					cfg.DeployTimeout = time.Hour
				}
				if c.pollEvery > 0 {
					cfg.pollEvery = c.pollEvery
				}
				cfg.HTTPClient.Transport = hanging{cfg.HTTPClient.Transport, func(r *http.Request) bool {
					if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, c.path) {
						return false
					}
					if reads++; reads <= c.after {
						return false
					}
					if c.cancel {
						cancel()
					}
					return true
				}}
			})
			start := time.Now()
			err := d.Install(ctx, certificate(t))
			if err == nil || !strings.Contains(err.Error(), c.want) || c.is != nil && !errors.Is(err, c.is) || !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("got %v", err)
			}
			if took := time.Since(start); took > 20*time.Second {
				t.Fatalf("took %s", took)
			}
		})
	}
}

// When the time runs out in a read that hangs, the error still says what
// went wrong before it.
func TestTimeoutKeepsTheEarlierFailure(t *testing.T) {
	d := dev(t, newFDM(), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	reads := 0
	err := d.whileRestarting(ctx, func(ctx context.Context) error {
		if reads++; reads == 1 {
			return &httpx.StatusError{Code: http.StatusServiceUnavailable}
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("got %v", err)
	}
}

// A failed deployment's error contains only the documented state and
// fixed recovery guidance, never a device-generated ID or message.
func TestDeployFailureHasNoDeviceText(t *testing.T) {
	for _, state := range []string{"DEPLOY_FAILED", "DEPLOY_TIMEOUT"} {
		err := deploymentRefused{label: deploymentStatus(state)}
		var refusal interface{ DeviceRefused() }
		if !errors.Is(err, errDeploy) || !errors.As(err, &refusal) || !strings.Contains(err.Error(), state) || !strings.Contains(err.Error(), "last deployment") {
			t.Fatalf("wrong terminal refusal: %v", err)
		}
	}
	if got := deploymentStatus("fixture-private-state"); got != "unrecognized state" {
		t.Fatal("unknown state text was not redacted")
	}
}

// Cisco's WebUICertificate model specifies an unordered trustChain:
// https://developer.cisco.com/docs/ftd-api-reference/latest/editwebuicertificate/
// An expected leaf with a different chain does not confirm the change.
func TestWrongChainAfterDeployLeavesPreviousCertificate(t *testing.T) {
	f := newFDM()
	f.internal["old"] = earlier(t, "old")
	f.web["certificate"] = map[string]any{"id": "old", "name": f.internal["old"]["name"], "type": "internalcertificate"}
	f.deployed = "old"
	f.afterDeploy = func() { f.web["trustChain"] = []any{} }
	d := dev(t, f, func(c *Config) { c.readBack = 100 * time.Millisecond })
	err := d.Install(context.Background(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "trust chain") {
		t.Fatalf("want unconfirmed trust chain, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.internal["old"] == nil || f.deploys != 1 {
		t.Fatalf("unconfirmed read-back triggered clean-up: old present %v, deployments %d", f.internal["old"] != nil, f.deploys)
	}
}

// An old web worker can briefly return yesterday's issuer references. Wait
// for the new state before even attempting HTTPS confirmation or cleanup.
func TestStaleTrustChainReadBackRecovers(t *testing.T) {
	f := newFDM()
	f.internal["old"] = earlier(t, "old")
	f.afterDeploy = func() { f.staleChainReads = 2 }
	d := dev(t, f, nil)
	checked := false
	d.confirmHTTPS = func(_ context.Context, _ []byte) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		checked = true
		if f.staleChainReads != 0 || f.internal["old"] == nil {
			t.Fatal("cleanup confirmation ran before the new chain was read back")
		}
		return nil
	}
	if err := d.Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !checked || f.internal["old"] != nil || f.deploys != 2 {
		t.Fatalf("expected cleanup after recovery: checked %v, old present %v, deployments %d", checked, f.internal["old"] != nil, f.deploys)
	}
}

// The FDM System Settings guide documents that HTTPS restarts:
// https://www.cisco.com/c/en/us/td/docs/security/firepower/770/fdm/fptd-fdm-config-guide-770/fptd-fdm-system.html
// Keep the previous object until a fresh HTTPS connection corroborates the
// API, including when rotating to a new key type.
func TestRepeatedRotationsKeepOldWhileHTTPSIsUnconfirmed(t *testing.T) {
	f := newFDM()
	d := dev(t, f, nil)
	previous := ""
	for _, step := range []struct {
		rsa, ready bool
		key        string
	}{{true, true, "RSA"}, {false, false, "EC"}, {true, true, "RSA"}} {
		leaf, chain, key := testcert.Issued(step.rsa, "ftd.example.com")
		d.confirmHTTPS = func(_ context.Context, _ []byte) error {
			if !step.ready {
				return fmt.Errorf("fake: FDM web server restarting")
			}
			return nil
		}
		if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		if !strings.Contains(f.lastKey, "BEGIN "+step.key+" PRIVATE KEY") || (previous != "" && (f.internal[previous] == nil) != step.ready) {
			f.mu.Unlock()
			t.Fatalf("incorrect key or cleanup after %s rotation", step.key)
		}
		previous = f.deployed
		f.mu.Unlock()
	}
}

func TestCleanupDoesNotStageDeletesAlongsideOtherChanges(t *testing.T) {
	f := newFDM()
	f.internal["old"] = earlier(t, "old")
	d := dev(t, f, nil)
	d.confirmHTTPS = func(context.Context, []byte) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.pending = append(f.pending, map[string]string{"id": "other", "name": "separate change", "type": "networkobject"})
		return nil
	}
	if err := d.Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.internal["old"] == nil || f.deploys != 1 || len(f.pending) != 1 {
		t.Fatalf("cleanup staged a deletion beside another change: old present %v, deploys %d, pending %d", f.internal["old"] != nil, f.deploys, len(f.pending))
	}
}

// The local waiting budget can expire while FDM is still deploying. The
// FDM answer does not yet justify repeating or treating the install as failed.
func TestDeployStillRunningAtLocalDeadlineLeavesOutcomeOpen(t *testing.T) {
	f := newFDM()
	f.holdDeploy = true
	d := dev(t, f, func(c *Config) {
		c.DeployTimeout = 200 * time.Millisecond
		c.pollEvery = time.Second
	})
	err := d.Install(context.Background(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "still DEPLOYING") {
		t.Fatalf("want an open deployment outcome, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deploys != 1 || f.deployed != "d1" {
		t.Fatalf("unexpected repeat deploy or premature activation: deployment count %d, current %s", f.deploys, f.deployed)
	}
}

func TestCleanupStopsIfWebSettingChangesDuringHTTPSCheck(t *testing.T) {
	f := newFDM()
	f.internal["old"] = earlier(t, "old")
	d := dev(t, f, nil)
	d.confirmHTTPS = func(context.Context, []byte) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		// Simulate a separate completed change before pruning starts.
		f.web["certificate"] = map[string]any{"id": "d1", "type": "internalcertificate"}
		f.deployed = "d1"
		return nil
	}
	if err := d.Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.internal["old"] == nil || f.deploys != 1 {
		t.Fatalf("configuration changed during HTTPS check: old present %v, deploys %d", f.internal["old"] != nil, f.deploys)
	}
}

// The object name holds only the end of the serial number. An object of this
// name whose certificate is another one is never used; the same certificate
// is, without a second upload.
func TestExistingObjectWithAnotherCertificate(t *testing.T) {
	crt := certificate(t)
	leaf, _ := certpush.LeafFromPEM(crt.CertPEM)
	name := ciscocli.TrustpointName("certpush", leaf)
	other := certificate(t)
	for _, tc := range []struct {
		what string
		pem  []byte
		ok   bool
	}{{"another certificate", other.CertPEM, false}, {"this certificate", crt.CertPEM, true}} {
		t.Run(tc.what, func(t *testing.T) {
			f := newFDM()
			f.internal["x1"] = map[string]any{"id": "x1", "name": name, "version": "v1", "type": "internalcertificate", "certType": "UPLOAD", "cert": string(tc.pem)}
			err := dev(t, f, nil).Install(context.Background(), crt)
			uploads := strings.Count(strings.Join(f.calls, "\n"), "POST /object/internalcertificates")
			if !tc.ok {
				if err == nil || !strings.Contains(err.Error(), "holds another certificate") {
					t.Fatalf("got %v", err)
				}
				if uploads != 0 || f.deploys != 0 || f.web["certificate"].(map[string]any)["id"] != "d1" {
					t.Fatal("changed the device")
				}
				return
			}
			if err != nil || uploads != 0 || f.web["certificate"].(map[string]any)["id"] != "x1" {
				t.Fatalf("%v, %d uploads", err, uploads)
			}
		})
	}
}

// Answers FDM's reference doesn't allow stop the run before the web UI
// setting changes.
func TestOddAnswersChangeNothing(t *testing.T) {
	type hookFn = func(w http.ResponseWriter, method, path string, body map[string]any) bool
	wants := map[string]string{"no access token": "no access_token", "object without an id": "has no id",
		"no web UI setting": "got 0", "two web UI settings": "got 2", "CA upload refused": "422", "listing fails": "500",
		"deployment without an id": "deployment has no id"}
	for name, hook := range map[string]hookFn{
		"two web UI settings": func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
			if method == "GET" && path == "/devicesettings/default/webuicertificates" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"items":[{"id":"a"},{"id":"b"}],"paging":{"count":2,"offset":0}}`))
				return true
			}
			return false
		},
		"no access token": func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
			if path == "/fdm/token" && method == "POST" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"token_type":"Bearer"}`))
				return true
			}
			return false
		},
		"object without an id": func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
			if method == "POST" && path == "/object/internalcertificates" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"name":"x","type":"internalcertificate"}`))
				return true
			}
			return false
		},
		"no web UI setting": func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
			if method == "GET" && path == "/devicesettings/default/webuicertificates" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"items":[],"paging":{"count":0,"offset":0}}`))
				return true
			}
			return false
		},
		"CA upload refused": func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
			if method == "POST" && path == "/object/externalcacertificates" {
				w.WriteHeader(422)
				return true
			}
			return false
		},
		"listing fails": func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
			if method == "GET" && path == "/object/externalcacertificates" {
				w.WriteHeader(500)
				return true
			}
			return false
		},
		"deployment without an id": func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
			if method == "POST" && path == "/operational/deploy" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"state":"QUEUED"}`))
				return true
			}
			return false
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFDM()
			f.hook = hook
			if err := dev(t, f, nil).Install(context.Background(), certificateChain(t, false)); err == nil || !strings.Contains(err.Error(), wants[name]) {
				t.Fatalf("want %q, got %v", wants[name], err)
			}
			if f.deployed != "" && f.deployed != "d1" {
				t.Fatalf("deployed %s", f.deployed)
			}
		})
	}
}

// The API version picks the path, as FDM's reference has it
// (/api/fdm/<version>/...).
func TestAPIVersionPath(t *testing.T) {
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.WriteHeader(400)
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "a", Password: "b", APIVersion: "v6", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Install(context.Background(), certificate(t))
	if len(paths) == 0 || paths[0] != "/api/fdm/v6/fdm/token" {
		t.Fatalf("paths %v", paths)
	}
}

func TestConfigErrors(t *testing.T) {
	for name, c := range map[string]Config{
		"no user":         {BaseURL: "https://ftd", Password: "b"},
		"no password":     {BaseURL: "https://ftd", Username: "a"},
		"bad API version": {BaseURL: "https://ftd", Username: "a", Password: "b", APIVersion: "v6/../x"},
		"bad prefix":      {BaseURL: "https://ftd", Username: "a", Password: "b", NamePrefix: "9x"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	d, err := New(Config{BaseURL: "https://ftd", Username: "a", Password: "b"})
	if err != nil || d.Name() != "ciscoftd" || d.cfg.DeployTimeout != 15*time.Minute || d.cfg.NamePrefix != "certpush" {
		t.Fatalf("%v %+v", err, d)
	}
}

// Redirects on the same host are followed, ten at most.
func TestRedirectsOnTheSameHost(t *testing.T) {
	var hops int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops++
		http.Redirect(w, r, "/again", http.StatusFound)
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "a", Password: "b", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certificate(t)); err == nil || !strings.Contains(err.Error(), "10 redirects") || hops != 10 {
		t.Fatalf("%d hops: %v", hops, err)
	}
}

// Somebody empties the web UI trust chain; the same certificate again puts
// the chain back, and a renewal never deletes the object it now uses.
func TestTrustChainRestoredAndCurrentKept(t *testing.T) {
	f := newFDM()
	d := dev(t, f, nil)
	crt := certificateChain(t, false)
	if err := d.Install(context.Background(), crt); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	want := f.web["trustChain"]
	f.web["trustChain"] = []any{}
	f.mu.Unlock()
	if err := d.Install(context.Background(), crt); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	got, _ := json.Marshal(f.web["trustChain"])
	was, _ := json.Marshal(want)
	f.mu.Unlock()
	if string(got) != string(was) || len(was) < 5 {
		t.Fatalf("trust chain %s, want %s", got, was)
	}
	// A renewal, the way TestFirstInstallAndRenewal makes one.
	f.mu.Lock()
	old := f.idOf(newName)
	f.internal[old] = earlier(t, old)
	f.web["certificate"].(map[string]any)["name"] = f.internal[old]["name"]
	f.mu.Unlock()
	if err := d.Install(context.Background(), crt); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	current := f.web["certificate"].(map[string]any)["id"].(string)
	for _, c := range f.calls {
		if c == "DELETE /object/internalcertificates/"+current {
			t.Fatalf("tried to delete the object in use: %v", f.calls)
		}
	}
}

// Where the list leaves out an object's certificate, the object itself is
// read; where that has none either, an object of this name is used only if
// the web UI already has it. Otherwise the certificate goes in again under
// another name.
func TestSameNameWithoutCertificateInTheList(t *testing.T) {
	crt := certificate(t)
	leaf, _ := certpush.LeafFromPEM(crt.CertPEM)
	name := ciscocli.TrustpointName("certpush", leaf)
	other := certificate(t)
	for _, tc := range []struct {
		what   string
		detail []byte // the certificate the object itself answers with
		bound  bool   // the web UI already uses the object
		ok     bool
		copied bool // it goes in again
	}{
		{"object holds this certificate", crt.CertPEM, false, true, false},
		{"object holds another certificate", other.CertPEM, false, false, false},
		{"no certificate anywhere", nil, false, true, true},
		{"not a readable certificate", []byte("hidden"), false, true, true},
		{"no certificate anywhere, in use with another chain", nil, true, false, false},
	} {
		t.Run(tc.what, func(t *testing.T) {
			f := newFDM()
			f.internal["x1"] = map[string]any{"id": "x1", "name": name, "version": "v1", "type": "internalcertificate", "certType": "UPLOAD"}
			if tc.bound {
				f.web["certificate"] = map[string]any{"id": "x1", "name": name, "type": "internalcertificate"}
				f.deployed = "x1"
			}
			f.hook = func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
				if method == "GET" && path == "/object/internalcertificates/x1" {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"id": "x1", "name": name, "version": "v1", "type": "internalcertificate", "cert": string(tc.detail)})
					return true
				}
				return false
			}
			err := dev(t, f, nil).Install(context.Background(), crt)
			if tc.ok {
				used := f.web["certificate"].(map[string]any)
				if err != nil || (used["id"] == "x1") == tc.copied || tc.copied && used["name"] != name+"-2" {
					t.Fatalf("%v, uses %v", err, used)
				}
				if _, left := f.internal["x1"]; !left {
					t.Fatal("deleted an object that nothing shows to be certpush's")
				}
				return
			}
			if err == nil {
				t.Fatal("used an object it couldn't tell was this certificate")
			}
			if strings.Contains(strings.Join(f.calls, "\n"), "PUT /devicesettings") || f.deploys != 0 {
				t.Fatal("changed the web UI setting")
			}
		})
	}
}

// A certificate has a limited number of objects whose certificate FDM
// doesn't show: then a run stops before it changes anything.
func TestTooManyUnprovenObjects(t *testing.T) {
	crt := certificate(t)
	leaf, _ := certpush.LeafFromPEM(crt.CertPEM)
	name := ciscocli.TrustpointName("certpush", leaf)
	f := newFDM()
	for i := range 9 {
		id, n := fmt.Sprintf("x%d", i+1), name
		if i > 0 {
			n = fmt.Sprintf("%s-%d", name, i+1)
		}
		f.internal[id] = map[string]any{"id": id, "name": n, "version": "v1", "type": "internalcertificate", "cert": "hidden"}
	}
	f.hook = func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
		if method != "GET" || !strings.HasPrefix(path, "/object/internalcertificates/") {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"internalcertificate","cert":"hidden"}`))
		return true
	}
	err := dev(t, f, nil).Install(context.Background(), crt)
	if err == nil || !strings.Contains(err.Error(), name+"-9") || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("got %v", err)
	}
	if calls := strings.Join(f.calls, "\n"); strings.Contains(calls, "POST /object") || strings.Contains(calls, "PUT ") || f.deploys != 0 {
		t.Fatalf("changed the device: %s", calls)
	}
}

// An object FDM shows no certificate for, which the web UI already uses, is
// only ever left as it is: a run that would change its trust chain stops
// before any upload, setting change or deployment.
func TestUnprovenBoundObjectKeepsItsChain(t *testing.T) {
	crt := certificateChain(t, false)
	leaf, _ := certpush.LeafFromPEM(crt.CertPEM)
	name := ciscocli.TrustpointName("certpush", leaf)
	f := newFDM()
	f.internal["x1"] = map[string]any{"id": "x1", "name": name, "version": "v1", "type": "internalcertificate", "certType": "UPLOAD"}
	f.web["certificate"] = map[string]any{"id": "x1", "name": name, "type": "internalcertificate"}
	f.web["trustChain"] = []any{}
	f.deployed = "x1"
	f.hook = func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
		if method == "GET" && path == "/object/internalcertificates/x1" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"x1","name":"` + name + `","version":"v1","type":"internalcertificate"}`))
			return true
		}
		return false
	}
	err := dev(t, f, nil).Install(context.Background(), crt)
	if err == nil || !strings.Contains(err.Error(), "won't change its trust chain") {
		t.Fatalf("got %v", err)
	}
	calls := strings.Join(f.calls, "\n")
	if strings.Contains(calls, "POST /object/externalcacertificates") || strings.Contains(calls, "PUT /devicesettings") || f.deploys != 0 {
		t.Fatalf("changed the device: %s", calls)
	}
}

// Where FDM shows no certificates, a later renewal with another leaf deletes
// only the object that the web server was seen to use. An object left by an
// interrupted run, or one an administrator named that way, stays for good.
func TestUnprovenObjectSurvivesLaterRenewals(t *testing.T) {
	first, second, third := issued(t), issued(t), issued(t)
	nameOf := func(c certpush.Certificate) string {
		leaf, err := certpush.LeafFromPEM(c.CertPEM)
		if err != nil {
			t.Fatal(err)
		}
		return ciscocli.TrustpointName("certpush", leaf)
	}
	f := newFDM()
	f.hook = f.hide
	stray := map[string]string{"x1": nameOf(first), "x2": "certpush-lab", "x3": nameOf(third) + "-7"}
	for id, n := range stray {
		f.internal[id] = map[string]any{"id": id, "name": n, "version": "v1", "type": "internalcertificate", "certType": "UPLOAD"}
	}
	for _, step := range []struct {
		cert certpush.Certificate
		now  string // the object in use afterwards
		gone string // and the one deleted
	}{
		{first, nameOf(first) + "-2", ""},
		{second, nameOf(second), nameOf(first) + "-2"},
		{third, nameOf(third), nameOf(second)},
	} {
		if err := dev(t, f, nil).Install(t.Context(), step.cert); err != nil {
			t.Fatal(err)
		}
		if used := f.web["certificate"].(map[string]any)["name"]; used != step.now {
			t.Fatalf("uses %v, want %s", used, step.now)
		}
		if step.gone != "" && f.idOf(step.gone) != "" {
			t.Fatalf("the replaced object %s is still there", step.gone)
		}
		for id, n := range stray {
			if f.internal[id] == nil {
				t.Fatalf("deleted %s, which nothing shows to be certpush's", n)
			}
		}
	}
}

// The object in use is only deleted when the web server shows that it holds
// the certificate its name comes from, with nothing waiting to be deployed.
func TestReplacedObjectNeedsProof(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(f *fdm, d *Device)
		gone bool
	}{
		{"served", func(*fdm, *Device) {}, true},
		{"another one served", func(_ *fdm, d *Device) {
			other, err := certpush.LeafFromPEM(issued(t).CertPEM)
			d.servedLeaf = func(context.Context) (*x509.Certificate, error) { return other, err }
		}, false},
		{"not reachable", func(_ *fdm, d *Device) {
			d.servedLeaf = func(context.Context) (*x509.Certificate, error) { return nil, io.EOF }
		}, false},
		{"the setting still waits", func(f *fdm, _ *Device) {
			f.pending = append(f.pending, map[string]string{"id": "web1", "name": "WebUICertificate", "type": "webuicertificate"})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFDM()
			f.hook = f.hide
			if err := dev(t, f, nil).Install(t.Context(), issued(t)); err != nil {
				t.Fatal(err)
			}
			old := f.web["certificate"].(map[string]any)["id"].(string)
			d := dev(t, f, nil)
			tc.mod(f, d)
			if err := d.Install(t.Context(), issued(t)); err != nil {
				t.Fatal(err)
			}
			if (f.internal[old] == nil) != tc.gone {
				t.Fatalf("deleted: %t", !tc.gone)
			}
		})
	}
}

// earlier is the object an earlier certpush run left for another certificate.
func earlier(t *testing.T, id string) map[string]any {
	t.Helper()
	crt := issued(t)
	leaf, err := certpush.LeafFromPEM(crt.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"id": id, "name": ciscocli.TrustpointName("certpush", leaf), "version": "v" + id, "type": "internalcertificate", "cert": string(crt.CertPEM)}
}

// issued is a certificate with a serial number of its own.
func issued(t *testing.T) certpush.Certificate {
	t.Helper()
	leaf, chain, key := testcert.Issued(true, "ftd.example.com")
	return certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
}

// The same object, unproven but with the same leaf and chain in place, is a
// rerun that changes nothing.
func TestUnprovenBoundObjectRerunIsNoOp(t *testing.T) {
	crt := certificateChain(t, false)
	f := newFDM()
	if err := dev(t, f, nil).Install(context.Background(), crt); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	id := f.idOf(newName)
	delete(f.internal[id], "cert")
	deploys := f.deploys
	f.mu.Unlock()
	f.hook = func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
		if method == "GET" && path == "/object/internalcertificates/"+id {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"` + id + `","name":"` + newName + `","version":"v1","type":"internalcertificate"}`))
			return true
		}
		return false
	}
	if err := dev(t, f, nil).Install(context.Background(), crt); err != nil {
		t.Fatal(err)
	}
	if f.deploys != deploys {
		t.Fatal("redeployed on a rerun")
	}
}

// FDM documents the management trustChain as optional.
// https://developer.cisco.com/docs/ftd-api-reference/latest/editwebuicertificate/
func TestLeafOnlyDoesNotCreateExternalCA(t *testing.T) {
	f := newFDM()
	d := dev(t, f, nil)
	cert := certificate(t)
	cert.ChainPEM = nil
	if err := d.Install(t.Context(), cert); err != nil {
		t.Fatal(err)
	}
	if f.deployed != f.idOf(newName) || f.deployed == "" || f.deploys != 1 {
		t.Fatal("the leaf-only object did not become the management certificate")
	}
	if chain, _ := f.web["trustChain"].([]any); len(chain) != 0 || len(f.external) != 0 {
		t.Fatal("a leaf-only renewal must not invent a trust-chain entry or CA object")
	}
}

type fdmBoundaryTransport func(*http.Request) (*http.Response, error)

func (f fdmBoundaryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Cancel before the named FDM request reaches the local stand-in. A
// started deployment must not be reported as confirmed by a canceled poll.
// https://developer.cisco.com/docs/ftd-api-reference/latest/editwebuicertificate/
func TestFDMCancellationAtNamedRequestBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
		deploys            int
	}{
		{"login", http.MethodPost, "/fdm/token", 0},
		{"pending changes", http.MethodGet, "/operational/pendingchanges", 0},
		{"look up internal certificates", http.MethodGet, "/object/internalcertificates", 0},
		{"read web settings", http.MethodGet, "/devicesettings/default/webuicertificates", 0},
		{"upload the leaf", http.MethodPost, "/object/internalcertificates", 0},
		{"look up intermediates", http.MethodGet, "/object/externalcacertificates", 0},
		{"upload intermediate", http.MethodPost, "/object/externalcacertificates", 0},
		{"write web settings", http.MethodPut, "/devicesettings/default/webuicertificates/web1", 0},
		{"start deployment", http.MethodPost, "/operational/deploy", 0},
		{"poll deployment", http.MethodGet, "/operational/deploy/job1", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := newFDM()
			stopped := false
			d := dev(t, f, func(c *Config) {
				client := *c.HTTPClient
				base := client.Transport
				client.Transport = fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
					if !stopped && r.Method == tc.method && strings.TrimPrefix(r.URL.Path, "/api/fdm/latest") == tc.path {
						stopped = true
						cancel()
						return nil, r.Context().Err()
					}
					return base.RoundTrip(r)
				})
				c.HTTPClient = &client
			})
			err := d.Install(ctx, certificate(t))
			if !stopped || !errors.Is(err, context.Canceled) {
				t.Fatalf("want cancellation at %s, got %v", tc.name, err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.deploys != tc.deploys || f.deployed != "d1" || f.internal["d1"] == nil {
				t.Fatal("a cancelled request was followed by unexpected activation or removal of the previous certificate")
			}
		})
	}
}

// Lose the first completed deployment read while switching key types.
// This is a transport fault on the local stand-in, not a claim about an
// FDM firmware version. The client must reread rather than redeploy.
// https://developer.cisco.com/docs/ftd-api-reference/latest/editwebuicertificate/
func TestFTDKeyTypeSwitchWithLostDeploymentRead(t *testing.T) {
	f := newFDM()
	armed, lost := false, false
	d := dev(t, f, func(c *Config) {
		c.KeepOld = true // isolate activation and readback from cleanup
		client := *c.HTTPClient
		base := client.Transport
		client.Transport = fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
			resp, err := base.RoundTrip(r)
			if err != nil || !armed || lost || r.Method != http.MethodGet ||
				!strings.Contains(r.URL.Path, "/operational/deploy/") {
				return resp, err
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				return nil, err
			}
			var step deployment
			if err := json.Unmarshal(body, &step); err == nil && step.State == "DEPLOYED" {
				lost = true
				return nil, io.ErrUnexpectedEOF
			}
			resp.Body = io.NopCloser(bytes.NewReader(body))
			return resp, nil
		})
		c.HTTPClient = &client
	})
	leaf, chain, key := testcert.Issued(true, "fdm.example.test")
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	old := f.deployed
	leaf, chain, key = testcert.Issued(false, "fdm.example.test")
	armed = true
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if !lost || f.deploys != 2 || f.jobs["job2"] < 3 || f.deployed == old || f.internal[old] == nil {
		t.Fatal("the switch was not confirmed by a reread, deployment was replayed, or the old object was removed")
	}
	if current := f.internal[f.deployed]; current == nil || current["cert"] != string(leaf) {
		t.Fatal("the fake did not bind the intended ECDSA leaf")
	}
}

// The answer to the new setting gets lost or says nothing certain: the
// setting is read back, never sent again, and only then deployed. A refusal
// ends the run at once.
func TestLostAnswerToTheSetting(t *testing.T) {
	answer := func(r *http.Request, code int, header http.Header) *http.Response {
		if header == nil {
			header = http.Header{}
		}
		return &http.Response{StatusCode: code, Header: header, Body: io.NopCloser(strings.NewReader("{}")), Request: r}
	}
	for _, tc := range []struct {
		name  string
		taken bool // the setting went in
		reply func(r *http.Request, cancel func()) (*http.Response, error)
		// What the run ends with, nil for success, and whether the caller
		// is told that the setting may have gone in.
		want    error
		unknown bool
	}{
		{"closed, taken", true, func(*http.Request, func()) (*http.Response, error) { return nil, io.EOF }, nil, false},
		{"closed, not taken", false, func(*http.Request, func()) (*http.Response, error) { return nil, io.EOF }, io.EOF, true},
		{"timeout, taken", true, func(*http.Request, func()) (*http.Response, error) { return nil, os.ErrDeadlineExceeded }, nil, false},
		{"timeout, not taken", false, func(*http.Request, func()) (*http.Response, error) { return nil, os.ErrDeadlineExceeded }, os.ErrDeadlineExceeded, true},
		{"gateway error, taken", true, func(r *http.Request, _ func()) (*http.Response, error) { return answer(r, 502, nil), nil }, nil, false},
		{"gateway error, not taken", false, func(r *http.Request, _ func()) (*http.Response, error) { return answer(r, 504, nil), nil }, &httpx.StatusError{Code: 504}, true},
		{"cancelled, taken", true, func(r *http.Request, cancel func()) (*http.Response, error) {
			cancel()
			return nil, r.Context().Err()
		}, context.Canceled, true},
		{"refused", false, func(r *http.Request, _ func()) (*http.Response, error) { return answer(r, 422, nil), nil }, &httpx.StatusError{Code: 422}, false},
		{"server error, taken", true, func(r *http.Request, _ func()) (*http.Response, error) { return answer(r, 500, nil), nil }, nil, false},
		{"server error, not taken", false, func(r *http.Request, _ func()) (*http.Response, error) { return answer(r, 500, nil), nil }, &httpx.StatusError{Code: 500}, true},
		{"redirect, taken", true, func(r *http.Request, _ func()) (*http.Response, error) {
			return answer(r, http.StatusTemporaryRedirect, http.Header{"Location": {r.URL.String()}}), nil
		}, nil, false},
		{"redirect, not taken", false, func(r *http.Request, _ func()) (*http.Response, error) {
			return answer(r, http.StatusTemporaryRedirect, http.Header{"Location": {r.URL.String()}}), nil
		}, &httpx.StatusError{Code: 307}, true},
		{"no connection", false, func(*http.Request, func()) (*http.Response, error) {
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		}, syscall.ECONNREFUSED, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f, puts := newFDM(), 0
			d := dev(t, f, func(c *Config) {
				client := *c.HTTPClient
				base := client.Transport
				client.Transport = fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
					if r.Method != http.MethodPut {
						return base.RoundTrip(r)
					}
					puts++
					if tc.taken {
						resp, err := base.RoundTrip(r)
						if err != nil {
							return resp, err
						}
						_ = resp.Body.Close()
					}
					return tc.reply(r, cancel)
				})
				c.HTTPClient, c.readBack = &client, 200*time.Millisecond
			})
			err := d.Install(ctx, certificate(t))
			f.mu.Lock()
			defer f.mu.Unlock()
			if puts != 1 || (f.deploys != 0) != (tc.want == nil) || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("%d updates, %d deployments, %v", puts, f.deploys, err)
			}
			var got, want *httpx.StatusError
			if errors.As(tc.want, &want) {
				if !errors.As(err, &got) || got.Code != want.Code {
					t.Fatalf("got %v, want HTTP %d", err, want.Code)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// The setting is in, but FDM no longer says what waits to be deployed.
func TestStagedSettingWhosePendingChangesCannotBeRead(t *testing.T) {
	f, set := newFDM(), false
	f.hook = func(w http.ResponseWriter, method, path string, _ map[string]any) bool {
		if method == http.MethodPut {
			set = true
		}
		if set && method == http.MethodGet && strings.HasPrefix(path, "/operational/pendingchanges") {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		return false
	}
	err := dev(t, f, nil).Install(t.Context(), certificate(t))
	if !set || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "not deployed") || f.deploys != 0 {
		t.Fatalf("%d deployments, %v", f.deploys, err)
	}
}

// Drop the receipt only after the stand-in received the request. Reads may
// fail, staged objects may exist, and a deployment may have started, but the
// provider must not replay a write or report it confirmed.
// https://developer.cisco.com/docs/ftd-api-reference/latest/editwebuicertificate/
func TestFTDInterruptedRepliesDoNotReplayActivation(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
		deploys            int
	}{
		{"login", http.MethodPost, "/fdm/token", 0},
		{"pending changes", http.MethodGet, "/operational/pendingchanges", 0},
		{"web setting", http.MethodGet, "/devicesettings/default/webuicertificates", 0},
		{"leaf upload", http.MethodPost, "/object/internalcertificates", 0},
		{"intermediate lookup", http.MethodGet, "/object/externalcacertificates", 0},
		{"intermediate upload", http.MethodPost, "/object/externalcacertificates", 0},
		{"start deployment", http.MethodPost, "/operational/deploy", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFDM()
			matches := 0
			d := dev(t, f, func(c *Config) {
				client := *c.HTTPClient
				base := client.Transport
				client.Transport = fdmBoundaryTransport(func(r *http.Request) (*http.Response, error) {
					resp, err := base.RoundTrip(r)
					if err != nil || r.Method != tc.method || strings.TrimPrefix(r.URL.Path, "/api/fdm/latest") != tc.path {
						return resp, err
					}
					matches++
					_ = resp.Body.Close()
					return nil, io.ErrUnexpectedEOF
				})
				c.HTTPClient = &client
			})
			if err := d.Install(t.Context(), certificate(t)); err == nil || matches != 1 {
				t.Fatal("a lost reply was treated as success, not reached, or replayed")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.deploys != tc.deploys || f.deployed != "d1" || f.internal["d1"] == nil {
				t.Fatal("an interrupted reply caused an unexpected deployment or retired the previous certificate")
			}
		})
	}
}
