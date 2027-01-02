package fakedev

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/pkcs12"
)

// The SonicWall fake's fixed settings.
const (
	swUser     = "admin"
	swPassword = "certpush-fake"
)

// Written from these public documents:
//   - https://assets-cms.sonicwall.com/technical-documentation/pdf/sonicos-7-0-0-0-api/sonicos-7-0-0-0-api.pdf (sessions, status answers, pending configuration)
//   - https://community.sonicwall.com/technology-and-support/discussion/comment/10885 (a login outside configuration mode, its answer, and the switch)
//   - https://www.sonicwall.com/support/knowledge-base/list-of-error-codes-for-sonicos-api-calls/241224060101190 (E_NON_CONFIG with HTTP 405, E_NO_MATCH with HTTP 400)
//   - https://community.sonicwall.com/technology-and-support/discussion/2426/import-certificate-via-sonicos-api (the 7.0 import, by SonicWall staff, and its error)
//   - https://gist.github.com/John-A-West/d0b61f354db8b4c7560f88239f802da0 (the 7.3 import's form)
//   - https://community.sonicwall.com/technology-and-support/discussion/3842/sonicos-api-endpoint-for-importing-ssl-certificate (choosing the management certificate; E_READ_ONLY)
//
// What they leave open:
//   - SonicWall doesn't document the certificate import itself; both forms come from its community site.
//   - Whether the web server restarts after the commit, and whether the commit's answer still arrives: here it restarts after answering; the fault commit-cut drops the answer.
//   - Whether the intermediates in the PKCS #12 file are served: here they are.
//   - When an imported certificate's name can be used: here at once, or, with the fault name-late, not at the first try.
//   - Whether POST /config-mode takes the mode from another administrator: here it refuses.
//   - What a second import does under a used name, or of a certificate that is there already: here both answer HTTP 500.
//   - What a full list of certificates answers: with the fault store-full, HTTP 500 to the import.
//   - Whether a certificate can be chosen whose CA it can't check: here it can; with the fault root-wanted not before the CA's root has come with an import.
//   - Whether the web server changes the kind of its key at once: here it does; with the fault keeps-ecdsa an RSA certificate waits for a restart once an ECDSA one is in use.
//   - When a commit is on the disk: here at once; with the fault saved-late a restart brings back what was there before the last commit.
//   - The words of errors: this fake's own.
func init() {
	register(Info{
		Name:     "sonicwall",
		Variants: []string{"7.0", "7.3"},
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"admin-busy", "another administrator is in configuration mode, so changes are refused (E_READ_ONLY) unless the login overrides them"},
			{"non-config", "a login without override starts outside configuration mode although nobody holds it, and changes are refused until it switches"},
			{"foreign-pending", "another administrator's uncommitted changes are listed as pending"},
			{"import", "every certificate import is refused"},
			{"name-late", "a new certificate's name is not known yet at the first try to use it"},
			{"commit", "every commit is refused"},
			{"commit-cut", "the commit works, but the connection drops before its answer"},
			{"commit-lost", "the connection drops during the commit, which changes nothing"},
			{"name-hidden", "the management certificate's name isn't in the answer"},
			{"restart-needed", "the commit asks for a restart of the firewall and the old certificate stays until then"},
			{"store-full", "there is no room for another certificate"},
			{"root-wanted", "a certificate can be chosen only once its CA's root has been imported"},
			{"keeps-ecdsa", "after an ECDSA certificate, an RSA one is used only after a restart of the firewall"},
			{"saved-late", "a restart brings back the certificate before the last commit"},
			{"restart-named", "the commit names a restart, but the new certificate is served without it"},
		},
	}, newSonicWall)
}

type sonicWall struct {
	e *Fake

	mu       sync.Mutex
	certs    map[string]tls.Certificate
	active   string // committed management certificate; "" is the factory one
	pending  string // chosen, not committed
	sessions map[string]bool
	override map[string]bool // sessions that pre-empted the other administrator
	config   map[string]bool // sessions in configuration mode
	fresh    string          // imported and not asked for yet
	before   string          // what was active before the last commit
	roots    [][]byte        // that came with an import
}

// reboot serves what the setting names, which can be another certificate than
// before.
func (s *sonicWall) reboot() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.sessions)
	s.pending = ""
	if s.e.flt.on("saved-late") {
		s.active = s.before
	}
	c, ok := s.certs[s.active]
	if !ok {
		c = s.e.own
	}
	s.e.web.swap(c)
}

func newSonicWall(e *Fake) (model, error) {
	return &sonicWall{e: e, certs: map[string]tls.Certificate{}, sessions: map[string]bool{}, override: map[string]bool{}, config: map[string]bool{}}, nil
}

// asksRecovery knows the refusals of certpush's provider over changes that
// wait for a commit, and over a certificate that is already there.
func (s *sonicWall) asksRecovery(refusal string) bool {
	return strings.Contains(refusal, "pending configuration before importing") || strings.Contains(refusal, "commit or cancel them first") ||
		strings.Contains(refusal, "if an interrupted run")
}

// recover is what certpush asks for after a run without an answer: cancel
// the pending change, and delete the certificates that aren't in use.
func (s *sonicWall) recover() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = ""
	maps.DeleteFunc(s.certs, func(n string, _ tls.Certificate) bool { return n != s.active })
}

func (s *sonicWall) env(url string) []string {
	form := "7.0"
	if s.e.opt.Variant == "7.3" {
		form = "7.3"
	}
	return []string{"CERTPUSH_SONICWALL_URL=" + url, "CERTPUSH_SONICWALL_USERNAME=" + swUser,
		"CERTPUSH_SONICWALL_PASSWORD=" + swPassword, "CERTPUSH_SONICWALL_INSECURE=true",
		"CERTPUSH_SONICWALL_IMPORT_FORM=" + form}
}

// swStatus writes the API's status object.
func swStatus(w http.ResponseWriter, code int, id, msg string, extra map[string]any) {
	level := "error"
	if id == "E_OK" {
		level = "info"
	}
	st := map[string]any{"success": id == "E_OK", "info": []map[string]string{{"level": level, "code": id, "message": msg}}}
	maps.Copy(st, extra)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": st})
}

func swOK(w http.ResponseWriter, extra map[string]any) {
	swStatus(w, http.StatusOK, "E_OK", "fake: done", extra)
}

const swImport = "/api/sonicos/import/certificates/cert-key-pair/name/"

func (s *sonicWall) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	p := r.URL.EscapedPath()
	shown, _, hasPass := strings.Cut(p, "/password/")
	if hasPass {
		shown += "/password/***"
	}
	s.e.log.printf("%s %s", r.Method, shown)

	s.mu.Lock()
	defer s.mu.Unlock()
	who, _, _ := net.SplitHostPort(r.RemoteAddr)
	user, pass, _ := r.BasicAuth()
	if user != swUser || pass != swPassword || s.e.flt.on("login") {
		swStatus(w, http.StatusUnauthorized, "E_UNAUTHORIZED", "fake: login refused", nil)
		return
	}
	if a := r.Header.Get("Accept"); a != "" && !strings.Contains(a, "application/json") && !strings.Contains(a, "*/*") {
		swStatus(w, http.StatusNotAcceptable, "E_ERROR", "fake: not acceptable", nil)
		return
	}
	if p == "/api/sonicos/auth" {
		switch r.Method {
		case http.MethodPost:
			var b struct {
				Override bool `json:"override"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&b)
			s.sessions[who], s.override[who] = true, b.Override
			busy := s.e.flt.on("admin-busy")
			s.config[who] = b.Override || !busy && !s.e.flt.on("non-config")
			mode, holder := "Yes", "NONE"
			if !s.config[who] {
				mode = "No"
			}
			if busy && !b.Override {
				holder = "WEB"
			}
			swOK(w, map[string]any{"info": []map[string]string{{"level": "info", "code": "E_OK", "message": "fake: done", "config_mode": mode, "curr_config_type": holder}}})
		case http.MethodDelete:
			// A session's uncommitted changes go with it.
			delete(s.sessions, who)
			s.pending = ""
			swOK(w, nil)
		default:
			swStatus(w, http.StatusMethodNotAllowed, "E_ERROR", "fake: unknown method", nil)
		}
		return
	}
	if !s.sessions[who] {
		swStatus(w, http.StatusUnauthorized, "E_UNAUTHORIZED", "fake: login refused", nil)
		return
	}
	if p == "/api/sonicos/config-mode" && r.Method == http.MethodPost && !s.e.flt.on("admin-busy") {
		s.config[who] = true
		swOK(w, nil)
		return
	}
	if r.Method != http.MethodGet && !s.config[who] && !s.e.flt.on("admin-busy") {
		swStatus(w, http.StatusMethodNotAllowed, "E_NON_CONFIG", "fake: this session may only read", nil)
		return
	}
	if r.Method != http.MethodGet && s.e.flt.on("admin-busy") && !s.override[who] {
		swStatus(w, http.StatusOK, "E_READ_ONLY", "fake: another administrator is configuring", nil)
		return
	}
	switch {
	case strings.HasPrefix(p, swImport) && r.Method == http.MethodPut:
		s.importCert(w, r, strings.TrimPrefix(p, swImport))
	case p == "/api/sonicos/administration/global" && r.Method == http.MethodGet:
		name := s.active
		if name == "" {
			name = "use-self-signed"
		}
		if s.e.flt.on("name-hidden") {
			swOK(w, nil)
			return
		}
		_ = json.NewEncoder(w).Encode(swGlobal(name))
	case p == "/api/sonicos/administration/global" && r.Method == http.MethodPut:
		s.choose(w, r)
	case p == "/api/sonicos/config/pending" && r.Method == http.MethodGet:
		out := map[string]any{}
		if s.pending != "" {
			out = swGlobal(s.pending)
		}
		if s.e.flt.on("foreign-pending") {
			out["address_objects"] = []map[string]any{{"ipv4": map[string]string{"name": "someone-elses-object"}, "pending": "ADD"}}
		}
		_ = json.NewEncoder(w).Encode(out)
	case p == "/api/sonicos/config/pending" && r.Method == http.MethodDelete:
		s.pending = ""
		swOK(w, nil)
	case p == "/api/sonicos/config/pending" && r.Method == http.MethodPost:
		s.commit(w)
	default:
		swStatus(w, http.StatusNotFound, "E_NOT_FOUND", "fake: API endpoint is not known to this fakedev.", nil)
	}
}

func swGlobal(name string) map[string]any {
	return map[string]any{"administration": map[string]any{"web_management": map[string]any{"certificate": map[string]string{"name": name}}}}
}

func (s *sonicWall) importCert(w http.ResponseWriter, r *http.Request, rest string) {
	fail := func(msg string) { swStatus(w, http.StatusOK, "E_ERROR", msg, nil) }
	const badFormat = "fake: not the form or file this import takes"
	escName, escPass, inPath := strings.Cut(rest, "/password/")
	name, err1 := url.PathUnescape(escName)
	pass, err2 := url.PathUnescape(escPass)
	if err1 != nil || err2 != nil || name == "" || strings.Contains(escName, "/") {
		swStatus(w, http.StatusNotFound, "E_NOT_FOUND", "fake: unknown path", nil)
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		swStatus(w, http.StatusNotAcceptable, "E_ERROR", "fake: not acceptable", nil)
		return
	}
	var file []byte
	if s.e.opt.Variant == "7.3" {
		// The password comes first, in the form.
		if inPath {
			fail(badFormat)
			return
		}
		a, okA := swPart(mr, "certPasswd")
		b, okB := swPart(mr, "certificate.exp")
		if !okA || !okB {
			fail(badFormat)
			return
		}
		pass, file = string(a), b
	} else {
		if !inPath {
			swStatus(w, http.StatusNotFound, "E_NOT_FOUND", "fake: unknown path", nil)
			return
		}
		b, ok := swPart(mr, "file")
		if !ok {
			fail(badFormat)
			return
		}
		file = b
	}
	if s.e.flt.on("import") {
		fail(badFormat)
		return
	}
	pair, why := readPKCS12(file, pass)
	if why != "" {
		fail(why)
		return
	}
	if s.e.flt.on("store-full") {
		swStatus(w, http.StatusInternalServerError, "E_ERROR", "fake: no room for it", nil)
		return
	}
	for n, c := range s.certs {
		if n == name || bytes.Equal(c.Certificate[0], pair.Certificate[0]) {
			swStatus(w, http.StatusInternalServerError, "E_ERROR", "fake: this name or certificate is there already", nil)
			return
		}
	}
	if top := pair.Certificate[len(pair.Certificate)-1]; selfSigned(top) {
		s.roots = append(s.roots, top)
	}
	s.certs[name], s.fresh = pair, name
	swOK(w, nil)
}

// swPart reads the next part of a form, which must have this name.
func swPart(mr *multipart.Reader, name string) ([]byte, bool) {
	p, err := mr.NextPart()
	if err != nil || p.FormName() != name {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(p, 1<<20))
	return b, err == nil
}

// readPKCS12 opens a PKCS #12 file and puts its certificates in serving
// order: the one the key belongs to, then its issuers.
func readPKCS12(file []byte, pass string) (tls.Certificate, string) {
	blocks, err := pkcs12.ToPEM(file, pass)
	if err != nil {
		if err == pkcs12.ErrIncorrectPassword {
			return tls.Certificate{}, "fake: The PKCS #12 password is wrong."
		}
		return tls.Certificate{}, "fake: The file is not a PKCS #12 file this fake can read: " + err.Error()
	}
	var certs []*x509.Certificate
	var keyPEM []byte
	for _, b := range blocks {
		if b.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				certs = append(certs, c)
			}
			continue
		}
		b.Headers = nil
		if _, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			b.Type = "EC PRIVATE KEY"
		}
		keyPEM = pem.EncodeToMemory(b)
	}
	if len(certs) == 0 || keyPEM == nil {
		return tls.Certificate{}, "fake: The PKCS #12 file needs a certificate and its private key."
	}
	for i, c := range certs {
		pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), keyPEM)
		if err != nil {
			continue
		}
		others := append(append([]*x509.Certificate{}, certs[:i]...), certs[i+1:]...)
		for last := c; ; {
			next := -1
			for j, o := range others {
				if bytes.Equal(last.RawIssuer, o.RawSubject) && last.CheckSignatureFrom(o) == nil {
					next = j
				}
			}
			if next < 0 {
				return pair, ""
			}
			last = others[next]
			pair.Certificate = append(pair.Certificate, last.Raw)
			others = append(others[:next], others[next+1:]...)
		}
	}
	return tls.Certificate{}, "fake: The private key does not match the certificate."
}

func (s *sonicWall) choose(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Administration struct {
			WebManagement struct {
				Certificate struct {
					Name string `json:"name"`
				} `json:"certificate"`
			} `json:"web_management"`
		} `json:"administration"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&b) != nil {
		swStatus(w, http.StatusBadRequest, "E_SYNTAX", "fake: not readable JSON", nil)
		return
	}
	name := b.Administration.WebManagement.Certificate.Name
	if name == "" {
		swStatus(w, http.StatusBadRequest, "E_SYNTAX", "fake: This fake only sets administration.web_management.certificate.name.", nil)
		return
	}
	if _, ok := s.certs[name]; !ok {
		swStatus(w, http.StatusOK, "E_NOT_FOUND", "fake: no certificate "+name, nil)
		return
	}
	if s.fresh == name && s.e.flt.on("name-late") {
		s.fresh = ""
		swStatus(w, http.StatusBadRequest, "E_NO_MATCH", "fake: nothing here is called "+name, nil)
		return
	}
	if s.e.flt.on("root-wanted") && !s.checks(s.certs[name]) {
		swStatus(w, http.StatusBadRequest, "E_NO_MATCH", "fake: nothing here is called "+name, nil)
		return
	}
	s.pending = name
	swOK(w, map[string]any{"cli": map[string]any{"pending_config": true, "restart_required": "NONE"}})
}

// checks says whether c leads to a root that is there.
func (s *sonicWall) checks(c tls.Certificate) bool {
	top, err := x509.ParseCertificate(c.Certificate[len(c.Certificate)-1])
	return err == nil && slices.ContainsFunc(s.roots, func(der []byte) bool {
		root, err := x509.ParseCertificate(der)
		return err == nil && (top.Equal(root) || top.CheckSignatureFrom(root) == nil)
	})
}

func selfSigned(der []byte) bool {
	c, err := x509.ParseCertificate(der)
	return err == nil && bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func (s *sonicWall) commit(w http.ResponseWriter) {
	if s.e.flt.on("commit") {
		swStatus(w, http.StatusOK, "E_ERROR", "fake: commit refused", nil)
		return
	}
	if s.e.flt.on("commit-lost") {
		s.pending = ""
		cut(w)
		return
	}
	restart := "NONE"
	if s.pending != "" && s.pending != s.active {
		rsaAfterEC := false
		if old, ok := s.certs[s.active]; ok {
			_, was := old.PrivateKey.(*ecdsa.PrivateKey)
			_, is := s.certs[s.pending].PrivateKey.(*rsa.PrivateKey)
			rsaAfterEC = was && is
		}
		s.before, s.active = s.active, s.pending
		if s.e.flt.on("restart-needed") || rsaAfterEC && s.e.flt.on("keeps-ecdsa") {
			restart = "APPLIANCE"
		} else {
			s.e.web.serve(s.certs[s.active])
		}
		if s.e.flt.on("restart-named") {
			restart = "APPLIANCE"
		}
	}
	s.pending = ""
	if s.e.flt.on("commit-cut") {
		cut(w)
		return
	}
	swOK(w, map[string]any{"cli": map[string]any{"pending_config": false, "restart_required": restart}})
}
