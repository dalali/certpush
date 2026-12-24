package fakedev

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

// The OneView fake's fixed settings.
const (
	ovUser     = "administrator"
	ovPassword = "certpush-fake"
	ovLogin    = "/rest/login-sessions"
	ovCert     = "/rest/certificates/https"
)

// Written from these public documents:
//   - https://support.hpe.com/docs/display/public/dp00007131en_us/index.html#appliance-certificates (API 8200: the signing request, the import and the restart after it)
//   - https://support.hpe.com/docs/display/public/dp00007131en_us/index.html#rest/login-sessions
//   - https://community.hpe.com/t5/hpe-oneview/rest-api-upload-ca-chain/m-p/7260085 (the CA has to be trusted by OneView first)
//
// What they leave open:
//   - Whether a certificate that doesn't fit fails at once or in the task: here an unknown CA fails at once (HTTP 400) and a wrong key in the task.
//   - When the web services restart, and whether the session outlives it: here when the task completes, and it doesn't; with the fault restart-early, before that.
//   - Whether the intermediates are served: here they are.
func init() {
	register(Info{
		Name:     "oneview",
		Verified: true,
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"csr", "no signing request can be made (HTTP 500)"},
			{"unknown-ca", "the import is refused because OneView doesn't trust the CA (HTTP 400)"},
			{"import", "the import task ends in Error"},
			{"import-hangs", "the import task never ends"},
			{"restart-early", "the web services restart before the task is seen to complete"},
			{"cut-short", "the web services restart during the task, which then changes nothing"},
		},
	}, func(e *Fake) (model, error) {
		return &oneView{e: e, sessions: map[string]bool{}, tasks: map[string]*ovTask{}}, nil
	})
}

type ovTask struct {
	done  time.Time
	state string // the state it ends in
	pair  tls.Certificate
	hangs bool
	seen  bool
}

type oneView struct {
	e *Fake

	mu       sync.Mutex
	sessions map[string]bool
	tasks    map[string]*ovTask
	key      crypto.Signer // of the last signing request
}

func (o *oneView) env(url string) []string {
	return []string{"CERTPUSH_ONEVIEW_URL=" + url, "CERTPUSH_ONEVIEW_USERNAME=" + ovUser,
		"CERTPUSH_ONEVIEW_PASSWORD=" + ovPassword, "CERTPUSH_ONEVIEW_CA_FILE=" + o.e.trustFile}
}

func ovWrite(w http.ResponseWriter, code int, v any) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func ovFail(w http.ResponseWriter, code int, msg string) {
	ovWrite(w, code, map[string]string{"message": "fake: " + msg})
}

func (o *oneView) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	o.e.log.printf("%s %s", r.Method, r.URL.Path)
	if r.Header.Get("X-API-Version") != "8200" {
		ovFail(w, http.StatusBadRequest, "only knows API version 8200")
		return
	}
	var in map[string]any
	if data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20)); len(data) > 0 && json.Unmarshal(data, &in) != nil {
		ovFail(w, http.StatusBadRequest, "not readable JSON")
		return
	}
	str := func(k string) string { s, _ := in[k].(string); return s }
	o.mu.Lock()
	defer o.mu.Unlock()
	if r.URL.Path == ovLogin && r.Method == http.MethodPost {
		if str("userName") != ovUser || str("password") != ovPassword || o.e.flt.on("login") {
			ovFail(w, http.StatusUnauthorized, "login refused")
			return
		}
		id := uuid()
		o.sessions[id] = true
		ovWrite(w, http.StatusOK, map[string]string{"sessionID": id})
		return
	}
	id := r.Header.Get("Auth")
	if !o.sessions[id] {
		ovFail(w, http.StatusUnauthorized, "no such session")
		return
	}
	switch {
	case r.URL.Path == ovLogin && r.Method == http.MethodDelete:
		delete(o.sessions, id)
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == ovCert+"/certificaterequest" && r.Method == http.MethodPost:
		o.request(w, str("commonName"), str("alternativeName"))
	case r.URL.Path == ovCert && r.Method == http.MethodPut:
		o.install(w, str("base64Data"))
	case strings.HasPrefix(r.URL.Path, "/rest/tasks/") && r.Method == http.MethodGet:
		o.task(w, path.Base(r.URL.Path))
	default:
		ovFail(w, http.StatusNotFound, "unknown path")
	}
}

func (o *oneView) request(w http.ResponseWriter, cn, sans string) {
	if cn == "" {
		ovFail(w, http.StatusBadRequest, "commonName is missing")
		return
	}
	if o.e.flt.on("csr") {
		ovFail(w, http.StatusInternalServerError, "no signing request")
		return
	}
	key, req, err := signingRequest(pkix.Name{CommonName: cn}, sans, 2048)
	if err != nil {
		ovFail(w, http.StatusBadRequest, "these names can't be used")
		return
	}
	o.key = key
	ovWrite(w, http.StatusOK, map[string]string{"base64Data": string(req)})
}

// signingRequest makes an RSA key and a PEM request for it. names are
// separated by commas.
func signingRequest(subject pkix.Name, names string, bits int) (*rsa.PrivateKey, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.CertificateRequest{Subject: subject}
	for _, n := range strings.Split(names, ",") {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if n != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), err
}

func (o *oneView) install(w http.ResponseWriter, chain string) {
	certs, _ := splitPEM([]byte(chain))
	if len(certs) == 0 {
		ovFail(w, http.StatusBadRequest, "not a readable certificate")
		return
	}
	if o.e.flt.on("unknown-ca") {
		ovFail(w, http.StatusBadRequest, "the CA isn't trusted here")
		return
	}
	t := &ovTask{done: time.Now().Add(o.e.opt.JobTime), state: "Completed", hangs: o.e.flt.on("import-hangs")}
	for _, c := range certs {
		t.pair.Certificate = append(t.pair.Certificate, c.Bytes)
	}
	t.pair.PrivateKey = o.key
	leaf, err := x509.ParseCertificate(certs[0].Bytes)
	if err != nil || o.key == nil || !leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(o.key.Public()) || o.e.flt.on("import") {
		t.state = "Error"
	}
	id := uuid()
	o.tasks[id] = t
	ovWrite(w, http.StatusAccepted, map[string]string{"uri": "/rest/tasks/" + id, "taskState": "Starting"})
	switch {
	case o.e.flt.on("cut-short"):
		clear(o.sessions)
	case o.e.flt.on("restart-early") && t.state == "Completed":
		o.apply(t)
	}
}

func (o *oneView) task(w http.ResponseWriter, id string) {
	t := o.tasks[id]
	if t == nil {
		ovFail(w, http.StatusNotFound, "no such task")
		return
	}
	state := "Running"
	if !t.hangs && !time.Now().Before(t.done) {
		state = t.state
	}
	ovWrite(w, http.StatusOK, map[string]string{"uri": "/rest/tasks/" + id, "taskState": state})
	if state == "Completed" {
		o.apply(t)
	}
}

// apply serves the imported certificate and ends every session.
func (o *oneView) apply(t *ovTask) {
	if t.seen {
		return
	}
	t.seen = true
	clear(o.sessions)
	o.e.web.serve(t.pair)
}
