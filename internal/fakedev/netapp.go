package fakedev

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// The NetApp fake's fixed settings.
const (
	ontapUser     = "admin"
	ontapPassword = "certpush-fake"
	ontapSVM      = "svm1"
	ontapSVMID    = "0e000000-0000-4000-8000-000000000001"
)

// Written from these public documents:
//   - https://docs.netapp.com/us-en/ontap-restapi/ontap/post-security-certificates.html
//   - https://docs.netapp.com/us-en/ontap-restapi-9181/security_certificates_endpoint_overview.html
//   - https://docs.netapp.com/us-en/ontap-restapi/delete-security-certificates-.html
//   - https://docs.netapp.com/us-en/ontap-restapi-9181/patch-cluster-web.html
//   - https://docs.netapp.com/us-en/ontap-restapi-991/patch-cluster.html
//   - https://docs.netapp.com/us-en/ontap-restapi/patch-svm-svms-web.html
//   - https://docs.netapp.com/us-en/ontap-restapi/ontap/get-cluster-jobs-.html
//
// What they leave open:
//   - The words of error messages: all are this fake's own; only the numeric codes are the documented ones.
//   - What installing a certificate under a used name answers: here error 1.
//   - How long the web services are away after the switch, and whether open connections are cut: here they restart when the job finishes.
//   - Whether the job is over before the new certificate is served: here not; with the fault served-late it is, by 300 ms.
//   - Whether a certificate in use by the web services can be deleted: here never (52560272), but with the fault deletes-any it can, and nothing is served then.
func init() {
	register(Info{
		Name:     "netapp",
		Variants: []string{"9.18", "9.9", "9.18-svm", "9.9-svm"},
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"import", "installing a certificate fails (error 3735646)"},
			{"commit", "the job that switches the web services fails (error 9830408)"},
			{"commit-hangs", "that job never finishes"},
			{"commit-cut", "the switch works, but the connection drops before its answer"},
			{"switch-forbidden", "the switch is refused (HTTP 403), as for a user without the right"},
			{"job-gone", "the switch works, and its job is deleted once it ends (HTTP 404)"},
			{"jobs-forbidden", "the switch works, but this user may not read jobs (HTTP 403)"},
			{"served-late", "the new certificate is served 300 ms after its job is over"},
			{"deletes-any", "a certificate can be deleted while it is served"},
			{"cleanup", "certificates can't be deleted (error 52560272, in use)"},
		},
	}, newNetApp)
}

type ontapCert struct {
	uuid, name, scope string
	pair              tls.Certificate
	public            string
}

type ontapJob struct {
	done  time.Time
	fail  bool
	hangs bool
	gone  bool // deleted once it ends
}

type netApp struct {
	e     *Fake
	major int
	svm   bool // settings point certpush at the SVM's web services

	svmWeb *webServer

	mu    sync.Mutex
	certs []*ontapCert
	inUse map[string]string // scope -> certificate UUID
	jobs  map[string]*ontapJob
	shown map[string]string // scope -> UUID of the certificate that is served
}

func uuid() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func newNetApp(e *Fake) (model, error) {
	n := &netApp{e: e, major: 18, inUse: map[string]string{}, jobs: map[string]*ontapJob{}, shown: map[string]string{}}
	version, svm := strings.CutSuffix(e.opt.Variant, "-svm")
	n.svm = svm
	if version == "9.9" {
		n.major = 9
	}
	first, err := factoryCert("netapp-svm1")
	if err != nil {
		return nil, err
	}
	for _, scope := range []string{"cluster", "svm"} {
		c := &ontapCert{uuid: uuid(), name: "factory", scope: scope}
		n.certs = append(n.certs, c)
		n.inUse[scope], n.shown[scope] = c.uuid, c.uuid
	}
	n.svmWeb, err = e.listen(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "certpush NetApp fake: web services of "+ontapSVM)
	}), first)
	return n, err
}

func (n *netApp) env(url string) []string {
	env := []string{"CERTPUSH_NETAPP_URL=" + url, "CERTPUSH_NETAPP_USERNAME=" + ontapUser,
		"CERTPUSH_NETAPP_PASSWORD=" + ontapPassword, "CERTPUSH_NETAPP_INSECURE=true"}
	if n.svm {
		env = append(env, "CERTPUSH_NETAPP_SVM="+ontapSVM, "CERTPUSH_NETAPP_VERIFY_ADDR="+n.svmWeb.addr)
	}
	if n.e.trustFile != "" {
		env = append(env, "CERTPUSH_NETAPP_ROOT_FILE="+n.e.trustFile)
	}
	return env
}

func ontapFail(w http.ResponseWriter, status int, code, msg, target string) {
	w.WriteHeader(status)
	e := map[string]string{"code": code, "message": msg}
	if target != "" {
		e["target"] = target
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"error": e})
}

func ontapWrite(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (n *netApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/hal+json")
	n.e.log.printf("%s %s", r.Method, r.URL.RequestURI())
	user, pass, _ := r.BasicAuth()
	if user != ontapUser || pass != ontapPassword || n.e.flt.on("login") {
		ontapFail(w, http.StatusUnauthorized, "6691623", "fake: login refused", "")
		return
	}
	data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	n.mu.Lock()
	defer n.mu.Unlock()
	svmPath := "/api/svm/svms/" + ontapSVMID
	webCluster, webSVM := "/api/cluster/web", svmPath+"/web"
	if n.major < 10 {
		// Before 9.10 the certificate is a field of the cluster and the SVM.
		webCluster, webSVM = "/api/cluster", svmPath
	}
	p, get := r.URL.Path, r.Method == http.MethodGet
	switch {
	case r.Method == http.MethodPatch && p == webCluster:
		n.choose(w, "cluster", data)
	case r.Method == http.MethodPatch && p == webSVM:
		n.choose(w, "svm", data)
	case get && p == "/api/cluster":
		full := fmt.Sprintf("fake 9.%d.1", n.major)
		out := map[string]any{"name": "cluster1", "version": map[string]any{"full": full, "generation": 9, "major": n.major, "minor": 1}}
		if p == webCluster {
			out["certificate"] = map[string]string{"uuid": n.inUse["cluster"]}
		}
		ontapWrite(w, http.StatusOK, out)
	case get && p == webCluster:
		ontapWrite(w, http.StatusOK, map[string]any{"enabled": true, "certificate": map[string]string{"uuid": n.inUse["cluster"]}})
	case get && p == webSVM:
		ontapWrite(w, http.StatusOK, map[string]any{"name": ontapSVM, "certificate": map[string]string{"uuid": n.inUse["svm"]}})
	case get && p == "/api/svm/svms":
		recs := []map[string]string{}
		if q := r.URL.Query().Get("name"); q == "" || q == ontapSVM {
			recs = append(recs, map[string]string{"uuid": ontapSVMID, "name": ontapSVM})
		}
		ontapWrite(w, http.StatusOK, map[string]any{"records": recs, "num_records": len(recs)})
	case get && p == "/api/security/certificates":
		n.list(w, r.URL.Query())
	case r.Method == http.MethodPost && p == "/api/security/certificates":
		n.install(w, r.URL.Query(), data)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/api/security/certificates/"):
		n.remove(w, path.Base(p))
	case get && strings.HasPrefix(p, "/api/cluster/jobs/"):
		n.job(w, path.Base(p))
	default:
		ontapFail(w, http.StatusNotFound, "3", "fake: unknown path", "")
	}
}

func (c *ontapCert) record() map[string]any {
	r := map[string]any{"uuid": c.uuid, "name": c.name, "scope": c.scope, "type": "server"}
	if c.scope == "svm" {
		r["svm"] = map[string]string{"name": ontapSVM, "uuid": ontapSVMID}
	}
	if c.public != "" {
		r["public_certificate"] = c.public
	}
	return r
}

func (n *netApp) list(w http.ResponseWriter, q url.Values) {
	recs := []map[string]any{}
	for _, c := range n.certs {
		name := true
		if want := q.Get("name"); want != "" {
			name, _ = path.Match(want, c.name) // "*" matches anything, as in ONTAP queries
		}
		if !name || (q.Get("type") != "" && q.Get("type") != "server") || (q.Get("scope") != "" && q.Get("scope") != c.scope) ||
			(q.Get("svm.name") != "" && (c.scope != "svm" || q.Get("svm.name") != ontapSVM)) {
			continue
		}
		recs = append(recs, c.record())
	}
	ontapWrite(w, http.StatusOK, map[string]any{"records": recs, "num_records": len(recs)})
}

func (n *netApp) install(w http.ResponseWriter, q url.Values, data []byte) {
	var b struct {
		Type   string            `json:"type"`
		Name   string            `json:"name"`
		CN     string            `json:"common_name"`
		Public string            `json:"public_certificate"`
		Key    string            `json:"private_key"`
		Chain  []string          `json:"intermediate_certificates"`
		SVM    map[string]string `json:"svm"`
	}
	if json.Unmarshal(data, &b) != nil {
		ontapFail(w, http.StatusBadRequest, "262179", "fake: not readable JSON", "")
		return
	}
	bad := func(code, msg, target string) { ontapFail(w, http.StatusBadRequest, code, msg, target) }
	c := &ontapCert{uuid: uuid(), name: b.Name, scope: "cluster"}
	if b.SVM != nil {
		if b.SVM["name"] != ontapSVM && b.SVM["uuid"] != ontapSVMID {
			bad("2621462", "fake: no such SVM", "svm.name")
			return
		}
		c.scope = "svm"
	}
	if c.name == "" {
		c.name = "cert-" + c.uuid[:8]
	}
	certs, _ := splitPEM([]byte(b.Public))
	switch {
	case b.Type != "server":
		bad("3735622", "This fake only installs certificates of type server.", "type")
	case b.Key == "":
		bad("3735693", "fake: the key is missing", "private_key")
	case len(certs) != 1:
		bad("52559975", "fake: not a readable certificate", "public_certificate")
	case n.e.flt.on("import"):
		ontapFail(w, http.StatusInternalServerError, "3735646", "fake: refused by the import fault", "")
	default:
		leaf, err := x509.ParseCertificate(certs[0].Bytes)
		if err != nil {
			bad("52559975", "fake: not a readable certificate", "public_certificate")
			return
		}
		if leaf.Subject.String() == "" && b.CN == "" {
			bad("3735676", "fake: no subject and no common_name", "common_name")
			return
		}
		if time.Now().Before(leaf.NotBefore) {
			bad("52559972", "fake: not valid yet", "public_certificate")
			return
		}
		if time.Now().After(leaf.NotAfter) {
			bad("52559973", "fake: expired", "public_certificate")
			return
		}
		if _, keys := splitPEM([]byte(b.Key)); len(keys) != 1 || keys[0].Type != "PRIVATE KEY" {
			bad("52560123", "fake: not a readable key", "private_key")
			return
		}
		bundle := pem.EncodeToMemory(certs[0])
		var last []byte
		for _, ica := range b.Chain {
			ic, _ := splitPEM([]byte(ica))
			if len(ic) != 1 {
				bad("52559975", "fake: not a readable intermediate", "intermediate_certificates")
				return
			}
			bundle = append(bundle, pem.EncodeToMemory(ic[0])...)
			last = ic[0].Bytes
		}
		if last != nil {
			// A chain must reach a self-signed root (reported in
			// https://github.com/endavis/infrafoundry/issues/1720). The
			// code is the fake's own.
			if root, err := x509.ParseCertificate(last); err != nil || !bytes.Equal(root.RawSubject, root.RawIssuer) {
				bad("1", "fake: the chain doesn't end at a root", "")
				return
			}
		}
		if c.pair, err = tls.X509KeyPair(bundle, []byte(b.Key)); err != nil {
			bad("52559976", "fake: the key belongs to another certificate", "")
			return
		}
		if slices.ContainsFunc(n.certs, func(o *ontapCert) bool { return o.scope == c.scope && o.name == c.name }) {
			ontapFail(w, http.StatusConflict, "1", "fake: name in use", "name")
			return
		}
		c.public = b.Public
		n.certs = append(n.certs, c)
		out := map[string]any{"num_records": 1}
		if q.Get("return_records") == "true" {
			out["records"] = []any{c.record()}
		}
		ontapWrite(w, http.StatusCreated, out)
	}
}

func (n *netApp) web(scope string) *webServer {
	if scope == "svm" {
		return n.svmWeb
	}
	return n.e.web
}

// choose switches a scope's web services to a certificate, in a job.
func (n *netApp) choose(w http.ResponseWriter, scope string, data []byte) {
	var b struct {
		Certificate struct{ UUID, Name string } `json:"certificate"`
	}
	if json.Unmarshal(data, &b) != nil {
		ontapFail(w, http.StatusBadRequest, "262179", "fake: not readable JSON", "")
		return
	}
	if n.e.flt.on("switch-forbidden") {
		ontapFail(w, http.StatusForbidden, "6", "fake: not permitted for this user", "")
		return
	}
	i := slices.IndexFunc(n.certs, func(c *ontapCert) bool {
		return c.scope == scope && (c.uuid == b.Certificate.UUID || (b.Certificate.UUID == "" && c.name == b.Certificate.Name))
	})
	if i < 0 {
		ontapFail(w, http.StatusBadRequest, "9830489", "fake: no such certificate here", "certificate.uuid")
		return
	}
	c, id := n.certs[i], uuid()
	j := &ontapJob{done: time.Now().Add(n.e.opt.JobTime), fail: n.e.flt.on("commit"), hangs: n.e.flt.on("commit-hangs"), gone: n.e.flt.on("job-gone")}
	n.jobs[id] = j
	if !j.fail && !j.hangs && n.inUse[scope] != c.uuid {
		n.e.later.after(n.e.opt.JobTime, func() {
			n.mu.Lock()
			n.inUse[scope] = c.uuid
			n.mu.Unlock()
			show := func() {
				n.mu.Lock()
				defer n.mu.Unlock()
				n.shown[scope] = c.uuid
				n.web(scope).serve(c.pair)
			}
			if n.e.flt.on("served-late") {
				n.e.later.after(300*time.Millisecond, show)
				return
			}
			show()
		})
	}
	if n.e.flt.on("commit-cut") {
		cut(w)
		return
	}
	ontapWrite(w, http.StatusAccepted, map[string]any{"job": map[string]any{"uuid": id, "_links": map[string]any{"self": map[string]string{"href": "/api/cluster/jobs/" + id}}}})
}

func (n *netApp) job(w http.ResponseWriter, id string) {
	if n.e.flt.on("jobs-forbidden") {
		ontapFail(w, http.StatusForbidden, "3", "fake: not permitted for this user", "")
		return
	}
	j := n.jobs[id]
	if j != nil && j.gone && !time.Now().Before(j.done) {
		delete(n.jobs, id)
		j = nil
	}
	if j == nil {
		ontapFail(w, http.StatusNotFound, "4", "fake: not there", "uuid")
		return
	}
	out := map[string]any{"uuid": id, "description": "fake: switch", "state": "running", "message": "fake: working", "code": 0}
	if !j.hangs && !time.Now().Before(j.done) {
		out["state"], out["message"] = "success", "fake: done"
		if j.fail {
			out["state"], out["message"], out["code"] = "failure", "fake: refused by the commit fault", 9830408
			out["error"] = map[string]string{"code": "9830408", "message": "fake: refused by the commit fault"}
		}
	}
	ontapWrite(w, http.StatusOK, out)
}

func (n *netApp) remove(w http.ResponseWriter, id string) {
	i := slices.IndexFunc(n.certs, func(c *ontapCert) bool { return c.uuid == id })
	if i < 0 {
		ontapFail(w, http.StatusNotFound, "4", "fake: not there", "uuid")
		return
	}
	if scope := n.certs[i].scope; n.e.flt.on("deletes-any") && n.shown[scope] == id {
		n.e.log.printf("deleted the certificate that is served")
		n.web(scope).swap()
	} else if n.inUse[scope] == id || n.e.flt.on("cleanup") {
		ontapFail(w, http.StatusConflict, "52560272", "fake: in use", "uuid")
		return
	}
	n.certs = slices.Delete(n.certs, i, i+1)
	ontapWrite(w, http.StatusOK, map[string]any{})
}
