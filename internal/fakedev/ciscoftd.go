package fakedev

import (
	"bytes"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The FTD fake's fixed login.
const (
	ftdUser     = "admin"
	ftdPassword = "certpush-fake"
)

// Written from these public documents:
//   - https://developer.cisco.com/docs/ftd-api-reference/latest/addinternalcertificate
//   - https://developer.cisco.com/docs/ftd-api-reference/latest/editwebuicertificate
//   - https://developer.cisco.com/docs/ftd-api-reference/latest/adddeployment
//   - https://www.cisco.com/c/en/us/td/docs/security/firepower/760/fdm/fptd-fdm-config-guide-760/fptd-fdm-system.html
//   - https://www.cisco.com/c/en/us/support/docs/security-vpn/public-key-infrastructure-pki/215850-certificate-installation-and-renewal-on.html
//
// The words of every message are this fake's own.
//
// What the documents leave open:
//   - Whether the web server is away while a new certificate is deployed: here it restarts when the job ends, or just after that in the variant late-restart. In the variant web-restart it already restarts for the new setting, before it answers.
//   - What a second object with the same name answers: here HTTP 422.
//   - What a second deployment answers while one is running: here it starts beside it; with the fault one-at-a-time HTTP 400, and the running one takes what is staged until its end.
//   - Which certificates are refused: here those whose chain has a gap; with the fault strict also an expired one, and one with another kind of key than its CA's (HTTP 422).
//   - Whether a login outlives the restart: here it does.
//   - Whether a list of internal certificates carries each one's "cert": here only the object itself does (getinternalcertificate), and in the variant hidden-certificate that one doesn't either.
func init() {
	register(Info{
		Name:     "ciscoftd",
		Variants: []string{"restart", "late-restart", "web-restart", "hidden-certificate"},
		Faults: []Fault{
			{"login", "the user name and password are refused"},
			{"import", "uploading a certificate is refused (HTTP 422)"},
			{"commit", "the deployment ends as DEPLOY_FAILED"},
			{"commit-hangs", "the deployment never ends"},
			{"commit-held", "deployments go on for as long as this fault is set"},
			{"others", "somebody else's change waits to be deployed"},
			{"import-cut", "a certificate object is made, but the connection drops before the answer"},
			{"token-expires", "the login stops working once a certificate object is made"},
			{"web-refused", "changing the web UI certificate setting is refused (HTTP 422)"},
			{"one-at-a-time", "no deployment can be started while another one runs (HTTP 400)"},
			{"strict", "expired certificates, and keys of another kind than their CA's, are refused (HTTP 422)"},
			{"read-only", "the user may look but not change anything (HTTP 403)"},
			{"starting", "the management service isn't ready yet (HTTP 503)"},
			{"slow", "every answer takes 30 ms"},
		},
	}, newFTD)
}

type ftdObject struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	cert    string
	pair    *tls.Certificate
}

type ftdJob struct {
	fail  bool
	ended time.Time // zero while it runs
}

type ftd struct {
	e *Fake

	mu      sync.Mutex
	n       int
	tokens  map[string]bool
	objects []*ftdObject
	leaf    string // the web server's certificate as staged
	chain   []string
	version string
	served  string // what is deployed: the staged leaf and chain in one text
	pending []map[string]string
	jobs    map[string]*ftdJob
	away    time.Time // the web server restarts until then
}

func newFTD(e *Fake) (model, error) {
	f := &ftd{e: e, tokens: map[string]bool{}, jobs: map[string]*ftdJob{}, version: "1", leaf: "builtin"}
	f.objects = []*ftdObject{{ID: "builtin", Version: "1", Name: "builtin", Type: "internalcertificate"}}
	f.served = f.staged()
	return f, nil
}

func (f *ftd) staged() string { return f.leaf + " " + strings.Join(f.chain, " ") }

func (f *ftd) env(url string) []string {
	env := []string{"CERTPUSH_CISCOFTD_URL=" + url, "CERTPUSH_CISCOFTD_USERNAME=" + ftdUser,
		"CERTPUSH_CISCOFTD_PASSWORD=" + ftdPassword, "CERTPUSH_CISCOFTD_INSECURE=true"}
	if f.e.trustFile != "" {
		env = append(env, "CERTPUSH_CISCOFTD_ROOT_FILE="+f.e.trustFile)
	}
	return env
}

func ftdAnswer(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func ftdFail(w http.ResponseWriter, status int, why string) {
	ftdAnswer(w, status, map[string]string{"message": "fake: " + why})
}

func (f *ftd) stage(id, name, typ string) {
	f.pending = append(f.pending, map[string]string{"entityId": id, "entityName": name, "entityType": typ})
}

func (f *ftd) find(id string) *ftdObject {
	for _, o := range f.objects {
		if o.ID == id {
			return o
		}
	}
	return nil
}

func (f *ftd) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	f.e.log.printf("%s %s", r.Method, r.URL.RequestURI())
	data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if f.e.flt.on("slow") {
		time.Sleep(30 * time.Millisecond)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Now().Before(f.away) {
		cut(w)
		return
	}
	if f.e.flt.on("starting") {
		ftdFail(w, http.StatusServiceUnavailable, "not ready yet")
		return
	}
	p, ok := strings.CutPrefix(r.URL.Path, "/api/fdm/latest")
	if !ok {
		ftdFail(w, http.StatusNotFound, "unknown path")
		return
	}
	if p == "/fdm/token" && r.Method == http.MethodPost {
		f.token(w, data)
		return
	}
	if tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); !f.tokens[tok] {
		ftdFail(w, http.StatusUnauthorized, "no valid token")
		return
	}
	if r.Method != http.MethodGet && f.e.flt.on("read-only") {
		ftdFail(w, http.StatusForbidden, "this user may only read")
		return
	}
	const internal, external, web = "/object/internalcertificates", "/object/externalcacertificates", "/devicesettings/default/webuicertificates"
	switch id := p[strings.LastIndex(p, "/")+1:]; r.Method + " " + strings.TrimSuffix(p, "/"+id) + "/" {
	case "GET /object/":
		var out []any
		for _, o := range f.objects {
			if o.Type+"s" == id {
				out = append(out, o)
			}
		}
		f.list(w, r, out)
	case "POST /object/":
		if p != internal && p != external {
			ftdFail(w, http.StatusNotFound, "unknown path")
			return
		}
		f.upload(w, strings.TrimSuffix(id, "s"), data)
	case "GET " + internal + "/":
		// One object, with its certificate; the list leaves it out.
		o := f.find(id)
		if o == nil || o.Type != "internalcertificate" {
			ftdFail(w, http.StatusNotFound, "no such object")
			return
		}
		answer := map[string]any{"id": o.ID, "version": o.Version, "name": o.Name, "type": o.Type, "cert": o.cert}
		if f.e.opt.Variant == "hidden-certificate" {
			delete(answer, "cert")
		}
		ftdAnswer(w, http.StatusOK, answer)
	case "DELETE " + internal + "/":
		f.remove(w, id)
	case "GET /devicesettings/default/":
		f.list(w, r, []any{f.setting()})
	case "PUT " + web + "/":
		if f.e.flt.on("web-refused") {
			ftdFail(w, http.StatusUnprocessableEntity, "refused by the web-refused fault")
			return
		}
		f.choose(w, id, data)
	case "GET /operational/":
		if id != "pendingchanges" {
			ftdFail(w, http.StatusNotFound, "unknown path")
			return
		}
		var out []any
		for _, c := range f.pending {
			out = append(out, c)
		}
		if f.e.flt.on("others") {
			out = append(out, map[string]string{"entityId": "theirs", "entityName": "their-network", "entityType": "networkobject"})
		}
		f.list(w, r, out)
	case "POST /operational/":
		f.deploy(w)
	case "GET /operational/deploy/":
		f.job(w, id)
	default:
		ftdFail(w, http.StatusNotFound, "unknown path")
	}
}

func (f *ftd) token(w http.ResponseWriter, data []byte) {
	var b struct {
		Grant    string `json:"grant_type"`
		Username string `json:"username"`
		Password string `json:"password"`
		Revoke   string `json:"token_to_revoke"`
	}
	_ = json.Unmarshal(data, &b)
	switch {
	case b.Grant == "revoke_token":
		delete(f.tokens, b.Revoke)
		ftdAnswer(w, http.StatusOK, map[string]string{})
	case b.Grant != "password" || b.Username != ftdUser || b.Password != ftdPassword || f.e.flt.on("login"):
		ftdFail(w, http.StatusBadRequest, "login refused")
	default:
		t := uuid()
		f.tokens[t] = true
		ftdAnswer(w, http.StatusOK, map[string]any{"access_token": t, "token_type": "Bearer", "expires_in": 1800})
	}
}

// list answers one page, by the offset and limit asked for.
func (f *ftd) list(w http.ResponseWriter, r *http.Request, all []any) {
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 {
		limit = 10
	}
	limit = min(limit, 3) // small pages, so that they are really followed
	from := min(max(offset, 0), len(all))
	page := append([]any{}, all[from:min(from+limit, len(all))]...)
	ftdAnswer(w, http.StatusOK, map[string]any{"items": page, "paging": map[string]int{"offset": offset, "limit": limit, "count": len(all)}})
}

func (f *ftd) setting() map[string]any {
	ref := func(id string) map[string]string {
		o := f.find(id)
		return map[string]string{"id": o.ID, "type": o.Type, "name": o.Name}
	}
	chain := []any{}
	for _, id := range f.chain {
		chain = append(chain, ref(id))
	}
	return map[string]any{"id": "web", "version": f.version, "name": "web", "type": "webuicertificate",
		"certificate": ref(f.leaf), "trustChain": chain}
}

func (f *ftd) upload(w http.ResponseWriter, typ string, data []byte) {
	var b struct {
		Name     string `json:"name"`
		CertType string `json:"certType"`
		Type     string `json:"type"`
		Cert     string `json:"cert"`
		Key      string `json:"privateKey"`
	}
	_ = json.Unmarshal(data, &b)
	certs, rest := splitPEM([]byte(b.Cert))
	switch {
	case b.Name == "" || b.Type != typ:
		ftdFail(w, http.StatusUnprocessableEntity, "a name and the type "+typ+" are needed")
		return
	case slices.ContainsFunc(f.objects, func(o *ftdObject) bool { return o.Type == typ && o.Name == b.Name }):
		ftdFail(w, http.StatusUnprocessableEntity, "name in use")
		return
	case len(certs) != 1 || len(rest) != 0:
		ftdFail(w, http.StatusUnprocessableEntity, "not one readable certificate")
		return
	case f.e.flt.on("import"):
		ftdFail(w, http.StatusUnprocessableEntity, "refused by the import fault")
		return
	}
	f.n++
	o := &ftdObject{ID: fmt.Sprintf("o%d", f.n), Version: "1", Name: b.Name, Type: typ, cert: b.Cert}
	if typ == "internalcertificate" {
		pair, err := tls.X509KeyPair([]byte(b.Cert), []byte(b.Key))
		if err != nil || b.CertType != "UPLOAD" {
			ftdFail(w, http.StatusUnprocessableEntity, "not an upload of a certificate with its own unencrypted key")
			return
		}
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil && f.e.flt.on("strict") {
			if _, rsaKey := pair.PrivateKey.(*rsa.PrivateKey); time.Now().After(leaf.NotAfter) || rsaKey != rsaSigned(leaf) {
				ftdFail(w, http.StatusUnprocessableEntity, "expired, or a key of another kind than its CA's")
				return
			}
		}
		o.pair = &pair
	}
	f.objects = append(f.objects, o)
	f.stage(o.ID, o.Name, typ)
	if typ == "internalcertificate" && f.e.flt.on("token-expires") {
		clear(f.tokens)
	}
	if f.e.flt.on("import-cut") {
		cut(w)
		return
	}
	ftdAnswer(w, http.StatusOK, o)
}

func (f *ftd) remove(w http.ResponseWriter, id string) {
	o := f.find(id)
	switch {
	case o == nil || o.Type != "internalcertificate":
		ftdFail(w, http.StatusNotFound, "no such object")
	case o.pair == nil || id == f.leaf:
		ftdFail(w, http.StatusUnprocessableEntity, "built in, or in use")
	default:
		f.objects = slices.DeleteFunc(f.objects, func(x *ftdObject) bool { return x == o })
		f.stage(o.ID, o.Name, o.Type)
		ftdAnswer(w, http.StatusNoContent, nil)
	}
}

// trust says what is wrong with a trust chain. The Device Manager guide wants
// every intermediate and root certificate of the web server certificate in
// it, and no other:
// https://www.cisco.com/c/en/us/td/docs/security/firepower/760/fdm/fptd-fdm-config-guide-760/fptd-fdm-system.html
func (f *ftd) trust(leaf string, chain []string) string {
	parse := func(id string) *x509.Certificate {
		certs, _ := splitPEM([]byte(f.find(id).cert))
		if len(certs) != 1 { // a built-in object shows none
			return nil
		}
		c, err := x509.ParseCertificate(certs[0].Bytes)
		if err != nil {
			return nil
		}
		return c
	}
	at := parse(leaf)
	if at == nil {
		return "the certificate can't be read"
	}
	left := map[string]*x509.Certificate{}
	for _, id := range chain {
		if left[id] != nil {
			return "the trust chain names a certificate twice"
		}
		if left[id] = parse(id); left[id] == nil {
			return "a certificate of the trust chain can't be read"
		}
	}
	signed := func(c, by *x509.Certificate) bool {
		return bytes.Equal(c.RawIssuer, by.RawSubject) && c.CheckSignatureFrom(by) == nil
	}
next:
	for !bytes.Equal(at.RawSubject, at.RawIssuer) || at.CheckSignature(at.SignatureAlgorithm, at.RawTBSCertificate, at.Signature) != nil {
		for id, c := range left {
			if signed(at, c) {
				at = c
				delete(left, id)
				continue next
			}
		}
		return "the trust chain lacks " + at.Issuer.CommonName
	}
	if len(left) > 0 {
		return "the trust chain has a certificate that isn't needed"
	}
	return ""
}

func (f *ftd) choose(w http.ResponseWriter, id string, data []byte) {
	type ref struct{ ID, Type string }
	var b struct {
		Version     string
		Type        string
		Certificate ref
		TrustChain  []ref
	}
	_ = json.Unmarshal(data, &b)
	if id != "web" || b.Type != "webuicertificate" || b.Version != f.version {
		ftdFail(w, http.StatusUnprocessableEntity, "not the setting, or not its latest version")
		return
	}
	var chain []string
	for _, c := range b.TrustChain {
		if o := f.find(c.ID); o == nil || o.Type != "externalcacertificate" {
			ftdFail(w, http.StatusUnprocessableEntity, "no such CA certificate")
			return
		}
		chain = append(chain, c.ID)
	}
	if o := f.find(b.Certificate.ID); o == nil || o.Type != "internalcertificate" {
		ftdFail(w, http.StatusUnprocessableEntity, "no such certificate")
		return
	}
	if said := f.trust(b.Certificate.ID, chain); said != "" {
		ftdFail(w, http.StatusUnprocessableEntity, said)
		return
	}
	v, _ := strconv.Atoi(f.version)
	f.leaf, f.chain, f.version = b.Certificate.ID, chain, strconv.Itoa(v+1)
	f.stage("web", "web", "webuicertificate")
	if f.e.opt.Variant == "web-restart" {
		f.away = time.Now().Add(f.e.opt.JobTime)
		cut(w)
		return
	}
	ftdAnswer(w, http.StatusOK, f.setting())
}

// deploy starts a job that puts everything staged in use at its end.
func (f *ftd) deploy(w http.ResponseWriter) {
	oneByOne := f.e.flt.on("one-at-a-time")
	if oneByOne {
		for _, j := range f.jobs {
			if j.ended.IsZero() {
				f.e.log.printf("refused: a deployment is running")
				ftdFail(w, http.StatusBadRequest, "a deployment is running")
				return
			}
		}
	}
	f.n++
	id := fmt.Sprintf("job%d", f.n)
	j := &ftdJob{fail: f.e.flt.on("commit")}
	f.jobs[id] = j
	apply, late := func() {}, f.e.opt.Variant == "late-restart"
	switch {
	case j.fail:
	case oneByOne:
		apply = f.take
	case !f.e.flt.on("commit-hangs"):
		staged := f.staged()
		var serve func()
		if o := f.find(f.leaf); staged != f.served && o.pair != nil {
			c := *o.pair
			for _, id := range f.chain {
				blocks, _ := splitPEM([]byte(f.find(id).cert))
				c.Certificate = append(slices.Clip(c.Certificate), blocks[0].Bytes)
			}
			serve = func() { f.e.web.serve(c) }
		}
		f.pending = nil
		f.served = staged
		if serve != nil && late {
			f.e.later.after(f.e.opt.JobTime+20*time.Millisecond, serve)
		} else if serve != nil {
			apply = serve
		}
	}
	if !f.e.flt.on("commit-hangs") {
		f.end(j, f.e.opt.JobTime, apply)
	}
	ftdAnswer(w, http.StatusOK, map[string]any{"id": id, "state": "QUEUED", "endTime": -1})
}

// end calls apply and ends the deployment once d has passed, both under f.mu,
// which the caller holds too.
func (f *ftd) end(j *ftdJob, d time.Duration, apply func()) {
	over := func() {
		apply()
		j.ended = time.Now()
	}
	if d == 0 && !f.e.flt.on("commit-held") {
		over()
		return
	}
	f.e.later.after(d, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.e.flt.on("commit-held") {
			f.end(j, 2*time.Millisecond, apply)
			return
		}
		over()
	})
}

// take puts in use what is staged now.
func (f *ftd) take() {
	if o := f.find(f.leaf); f.staged() != f.served && o.pair != nil {
		c := *o.pair
		for _, id := range f.chain {
			blocks, _ := splitPEM([]byte(f.find(id).cert))
			c.Certificate = append(slices.Clip(c.Certificate), blocks[0].Bytes)
		}
		f.e.web.serve(c)
	}
	f.pending, f.served = nil, f.staged()
}

func rsaSigned(c *x509.Certificate) bool {
	switch c.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA:
		return true
	}
	return false
}

func (f *ftd) job(w http.ResponseWriter, id string) {
	j := f.jobs[id]
	switch {
	case j == nil:
		ftdFail(w, http.StatusNotFound, "no such job")
	case j.ended.IsZero():
		ftdAnswer(w, http.StatusOK, map[string]any{"id": id, "state": "DEPLOYING", "endTime": -1})
	case j.fail:
		ftdAnswer(w, http.StatusOK, map[string]any{"id": id, "state": "DEPLOY_FAILED", "endTime": j.ended.UnixMilli(), "statusMessage": "fake: refused by the commit fault"})
	default:
		ftdAnswer(w, http.StatusOK, map[string]any{"id": id, "state": "DEPLOYED", "endTime": j.ended.UnixMilli()})
	}
}
