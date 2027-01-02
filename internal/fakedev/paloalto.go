package fakedev

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The Palo Alto fake's fixed settings.
const (
	panUser     = "admin"
	panPassword = "certpush-fake"
	panKey      = "certpush-fake-api-key"
	panProfile  = "mgmt-tls"
	panFactory  = "factory"
)

// Written from these public documents:
//   - https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/import-files-api
//   - https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-use-cases/manage-certificates-api
//   - https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
//   - https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-xml-api/pan-os-xml-api-error-codes
//   - https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/pan-os-api-authentication/get-your-api-key
//   - https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/certificate-management/replace-the-certificate-for-inbound-management-traffic
//   - https://docs.paloaltonetworks.com/pan-os/11-0/pan-os-admin/certificate-management/obtain-certificates/import-a-certificate-and-private-key
//   - https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClkoCAC (a chain in one file, server certificate first)
//   - https://docs.paloaltonetworks.com/ngfw/administration/certificate-management/secure-keys-with-hardware-security-module/set-up-connectivity-with-hsm-pan-os/set-up-connectivity-with-thales-ciphertrust-manager-hsm (a passphrase of fewer than 32 characters, for a related import)
//
// What they leave open:
//   - When the web server restarts after a commit: here, once a client has seen the job finish (or 10 seconds later); with the fault restart-early, before that.
//   - Whether pointing a service profile at a certificate that doesn't exist is refused at once or when committing: here, at once.
//   - The words of errors: all are this fake's own; only the numeric codes are the documented ones.
//   - Whether a certificate name may have a dot: the admin guide says letters, numbers, hyphens and underscores, while an example in the API guide has one; here it may.
//   - Whether a key that isn't encrypted is refused: here it is, since the docs call for the passphrase that encrypted it.
//   - Which certificates an import refuses: none here; with the fault picky an expired one and one without a subject.
//   - What a commit answers while the firewall can't take one, for example while another administrator holds a lock or right after a restart: with the fault commit-busy, an error and no job.
//   - Whether the import API limits the passphrase: here it does, to fewer than 32 characters, as a check of ours for that related limit.
func init() {
	register(Info{
		Name:     "paloalto",
		Variants: []string{"firewall", "panorama"},
		Faults: []Fault{
			{"login", "the API key is refused (HTTP 403)"},
			{"read-only", "the key's admin role may not change anything (code 16)"},
			{"import", "every certificate import is refused"},
			{"picky", "an expired certificate, or one without a subject, is refused"},
			{"commit", "every commit job finishes with FAIL and changes nothing"},
			{"commit-busy", "a commit is refused at once, without a job"},
			{"commit-hangs", "commit jobs never finish"},
			{"restart-early", "the web server restarts before the commit job reports that it finished"},
		},
	}, newPaloAlto)
}

// panConfig is a PAN-OS configuration, reduced to what a certificate
// renewal touches. Changes go to the candidate configuration and count once
// a commit copies them to the running one.
type panConfig struct {
	certs    map[string]tls.Certificate // certificate objects
	profiles map[string]string          // SSL/TLS service profile -> certificate name
}

func (c panConfig) clone() panConfig {
	return panConfig{maps.Clone(c.certs), maps.Clone(c.profiles)}
}

type panJob struct {
	id      int
	apply   *panConfig // what to make running; nil when the commit fails
	done    time.Time
	applied bool
	fail    bool
	hangs   bool
	stop    func() // takes back the change that comes without a question
}

type paloAlto struct {
	e    *Fake
	root string // where this model keeps SSL/TLS service profiles
	max  int    // longest certificate name

	mu        sync.Mutex
	running   panConfig
	candidate panConfig
	changed   bool // the candidate has uncommitted changes, all made by panUser
	jobs      map[int]*panJob
	nextJob   int
}

func newPaloAlto(e *Fake) (model, error) {
	p := &paloAlto{e: e, root: "/config/shared", max: 63, jobs: map[int]*panJob{}, nextJob: 2}
	if e.opt.Variant == "panorama" {
		// Panorama's own profiles; /config/shared there is for device groups.
		p.root, p.max = "/config/panorama", 31
	}
	// The state after the admin guide's setup: a service profile chosen under Device >
	// Setup > Management, with some certificate in it.
	p.running = panConfig{certs: map[string]tls.Certificate{panFactory: {}}, profiles: map[string]string{panProfile: panFactory}}
	p.candidate = p.running.clone()
	return p, nil
}

func (p *paloAlto) env(url string) []string {
	return []string{"CERTPUSH_PALOALTO_URL=" + url, "CERTPUSH_PALOALTO_API_KEY=" + panKey,
		"CERTPUSH_PALOALTO_TLS_PROFILE=" + panProfile, "CERTPUSH_PALOALTO_INSECURE=true",
		"CERTPUSH_PALOALTO_COMMIT_ADMIN=admin"}
}

func panEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func panError(w http.ResponseWriter, status, code int, msg string) {
	w.WriteHeader(status)
	c := ""
	if code != 0 {
		c = fmt.Sprintf(` code="%d"`, code)
	}
	fmt.Fprintf(w, `<response status="error"%s><msg><line>%s</line></msg></response>`, c, panEscape(msg))
}

func (p *paloAlto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml; charset=UTF-8")
	if r.URL.Path != "/api/" && r.URL.Path != "/api" {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	// Parameters come in the query, a form body, or beside a file.
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		_ = r.ParseMultipartForm(4 << 20)
	} else {
		_ = r.ParseForm()
	}
	q := r.Form
	if q == nil {
		q = url.Values{}
	}
	typ := q.Get("type")
	p.e.log.printf("%s /api/ type=%s%s", r.Method, typ, panDetail(q))

	p.mu.Lock()
	defer p.mu.Unlock()
	if typ == "keygen" {
		if q.Get("user") != panUser || q.Get("password") != panPassword || p.e.flt.on("login") {
			panError(w, http.StatusForbidden, 403, "fake: key or login refused")
			return
		}
		fmt.Fprintf(w, `<response status="success"><result><key>%s</key></result></response>`, panKey)
		return
	}
	key := r.Header.Get("X-PAN-KEY")
	if key == "" {
		key = q.Get("key")
	}
	if key != panKey || p.e.flt.on("login") {
		panError(w, http.StatusForbidden, 403, "fake: key or login refused")
		return
	}
	switch typ {
	case "version":
		m := "PA-VM"
		if p.e.opt.Variant == "panorama" {
			m = "Panorama"
		}
		fmt.Fprintf(w, `<response status="success"><result><sw-version>0.0.0-fake</sw-version><multi-vsys>off</multi-vsys><model>%s</model><serial>FAKE</serial></result></response>`, m)
	case "import":
		p.importCert(w, r, q)
	case "config":
		p.config(w, q)
	case "commit":
		p.commit(w, q)
	case "op":
		p.op(w, q)
	default:
		panError(w, http.StatusOK, 400, "fake: unknown type")
	}
}

// panDetail is the part of a request worth logging, without its secrets.
func panDetail(q url.Values) string {
	var s string
	for _, k := range []string{"category", "certificate-name", "format", "action", "xpath", "element", "cmd"} {
		if v := q.Get(k); v != "" {
			s += fmt.Sprintf(" %s=%q", k, v)
		}
	}
	return s
}

var panName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func (p *paloAlto) importCert(w http.ResponseWriter, r *http.Request, q url.Values) {
	name, cat := q.Get("certificate-name"), q.Get("category")
	fail := func(why string) {
		panError(w, http.StatusOK, 0, "fake: did not import "+name+": "+why)
	}
	if cat != "keypair" && cat != "certificate" {
		panError(w, http.StatusOK, 400, `This fake only imports category "keypair" and "certificate"`)
		return
	}
	if p.e.flt.on("read-only") {
		panError(w, http.StatusOK, 16, "fake: this role may not change anything")
		return
	}
	if !panName.MatchString(name) || len(name) > p.max {
		fail(fmt.Sprintf("The name must be 1 to %d letters, digits, dots, hyphens or underscores.", p.max))
		return
	}
	if f := q.Get("format"); f != "pem" {
		panError(w, http.StatusOK, 400, fmt.Sprintf("This fake only imports format=pem, not %q", f))
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		panError(w, http.StatusOK, 400, "fake: no file")
		return
	}
	defer file.Close()
	data, _ := io.ReadAll(file)
	if p.e.flt.on("import") {
		fail("fake: no readable certificate")
		return
	}
	certs, rest := splitPEM(data)
	if len(certs) == 0 {
		fail("fake: no readable certificate")
		return
	}
	for _, c := range certs {
		if _, err := x509.ParseCertificate(c.Bytes); err != nil {
			fail("fake: no readable certificate")
			return
		}
	}
	var pair tls.Certificate
	if cat == "keypair" {
		var why string
		if pair, why = panKeyPair(certs, rest, q.Get("passphrase")); why != "" {
			fail(why)
			return
		}
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err != nil || p.e.flt.on("picky") && (len(leaf.Subject.Names) == 0 || time.Now().After(leaf.NotAfter)) {
			fail("fake: expired, or without a subject")
			return
		}
	} else {
		for _, c := range certs {
			pair.Certificate = append(pair.Certificate, c.Bytes)
		}
	}
	p.candidate.certs[name] = pair
	p.changed = true
	fmt.Fprintf(w, `<response status="success"><result>fake: took %s</result></response>`, panEscape(name))
}

// panKeyPair decrypts the key and checks that it belongs to the first
// certificate in the file.
func panKeyPair(certs, rest []*pem.Block, pass string) (tls.Certificate, string) {
	if pass == "" {
		return tls.Certificate{}, "fake: A passphrase is required with a private key."
	}
	if len(pass) > 31 {
		return tls.Certificate{}, "fake: This fake takes a passphrase of fewer than 32 characters."
	}
	for _, b := range rest {
		if !strings.HasSuffix(b.Type, "PRIVATE KEY") {
			continue
		}
		if b.Type == "ENCRYPTED PRIVATE KEY" {
			return tls.Certificate{}, "fake: This fake only reads keys in the traditional encrypted PEM form (RSA or EC PRIVATE KEY with a DEK-Info header)."
		}
		//lint:ignore SA1019 Validate the existing PAN-OS legacy format in the fake only.
		if !x509.IsEncryptedPEMBlock(b) {
			return tls.Certificate{}, "fake: The private key is not encrypted."
		}
		//lint:ignore SA1019 Decode synthetic fixture key material in the existing legacy format.
		der, err := x509.DecryptPEMBlock(b, []byte(pass))
		if err != nil {
			return tls.Certificate{}, "fake: the passphrase doesn't open the key"
		}
		pair, err := tls.X509KeyPair(encodePEM(certs), pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: der}))
		if err != nil {
			return tls.Certificate{}, "fake: the key belongs to another certificate"
		}
		return pair, ""
	}
	return tls.Certificate{}, "fake: No private key found in the file."
}

var panProfilePath = regexp.MustCompile(`^(/config/[a-z]+)/ssl-tls-service-profile/entry\[@name=['"]([^'"]+)['"]\]$`)

// config handles action=set and action=get on an SSL/TLS service profile.
func (p *paloAlto) config(w http.ResponseWriter, q url.Values) {
	m := panProfilePath.FindStringSubmatch(q.Get("xpath"))
	if m == nil || m[1] != p.root {
		panError(w, http.StatusOK, 6, "fake: unknown path; this one only knows "+p.root+"/ssl-tls-service-profile/entry[@name='...']")
		return
	}
	name := m[2]
	switch q.Get("action") {
	case "get":
		cert, ok := p.candidate.profiles[name]
		if !ok {
			fmt.Fprint(w, `<response status="success" code="7"><result/></response>`)
			return
		}
		fmt.Fprintf(w, `<response status="success" code="19"><result total-count="1" count="1"><entry name="%s"><certificate>%s</certificate></entry></result></response>`, panEscape(name), panEscape(cert))
	case "set":
		if p.e.flt.on("read-only") {
			panError(w, http.StatusOK, 16, "fake: this role may not change anything")
			return
		}
		var el struct {
			Certificate *string `xml:"certificate"`
		}
		if xml.Unmarshal([]byte("<e>"+q.Get("element")+"</e>"), &el) != nil {
			panError(w, http.StatusOK, 18, "fake: not readable XML")
			return
		}
		if el.Certificate == nil {
			panError(w, http.StatusOK, 12, "fake: only sets <certificate>")
			return
		}
		cert := strings.TrimSpace(*el.Certificate)
		if _, ok := p.candidate.certs[cert]; !ok {
			panError(w, http.StatusOK, 12, fmt.Sprintf("fake: profile %s: there is no certificate %s", name, cert))
			return
		}
		if p.candidate.profiles[name] != cert {
			p.candidate.profiles[name] = cert
			p.changed = true
		}
		fmt.Fprint(w, `<response status="success" code="20"><msg>fake: done</msg></response>`)
	default:
		panError(w, http.StatusOK, 17, "fake: only knows action=set and action=get")
	}
}

func (p *paloAlto) commit(w http.ResponseWriter, q url.Values) {
	if p.e.flt.on("read-only") {
		panError(w, http.StatusOK, 16, "fake: this role may not change anything")
		return
	}
	var cmd struct {
		XMLName xml.Name  `xml:"commit"`
		Force   *struct{} `xml:"force"`
		Partial *struct {
			Admins []string `xml:"admin>member"`
		} `xml:"partial"`
	}
	if xml.Unmarshal([]byte(q.Get("cmd")), &cmd) != nil {
		panError(w, http.StatusOK, 18, "fake: not readable XML")
		return
	}
	if p.e.flt.on("commit-busy") {
		panError(w, http.StatusOK, 13, "fake: not now")
		return
	}
	mine := true
	if cmd.Partial != nil && len(cmd.Partial.Admins) > 0 {
		// A partial commit takes only the named admins' changes; every
		// change here was made with panUser's key.
		mine = false
		for _, a := range cmd.Partial.Admins {
			mine = mine || strings.TrimSpace(a) == panUser
		}
	}
	if (!p.changed || !mine) && cmd.Force == nil {
		// The provider recognizes the documented no-change message.
		fmt.Fprintf(w, `<response status="success" code="19"><msg>%s</msg></response>`, "There are no changes to commit.")
		return
	}
	j := &panJob{id: p.nextJob, done: time.Now().Add(p.e.opt.JobTime), fail: p.e.flt.on("commit"), hangs: p.e.flt.on("commit-hangs")}
	p.nextJob++
	if !j.fail && !j.hangs {
		c := p.candidate.clone()
		j.apply = &c
		p.changed = false
	}
	p.jobs[j.id] = j
	fmt.Fprintf(w, `<response status="success" code="19"><result><msg><line>fake: job %d started</line></msg><job>%d</job></result></response>`, j.id, j.id)
	if j.apply == nil {
		return
	}
	if p.e.flt.on("restart-early") {
		p.apply(j)
		return
	}
	// The commit takes effect whether or not anyone asks about the job.
	j.stop = p.e.later.after(p.e.opt.JobTime+p.e.opt.Unattended, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.apply(j)
	})
}

func (p *paloAlto) op(w http.ResponseWriter, q url.Values) {
	var cmd struct {
		XMLName xml.Name `xml:"show"`
		ID      string   `xml:"jobs>id"`
	}
	if xml.Unmarshal([]byte(q.Get("cmd")), &cmd) != nil || cmd.ID == "" {
		panError(w, http.StatusOK, 17, "fake: only knows <show><jobs><id>N</id></jobs></show>")
		return
	}
	id, _ := strconv.Atoi(strings.TrimSpace(cmd.ID))
	j := p.jobs[id]
	if j == nil {
		panError(w, http.StatusOK, 0, fmt.Sprintf("fake: no job %s", cmd.ID))
		return
	}
	status, result, progress := "ACT", "PEND", "55"
	if !j.hangs && !time.Now().Before(j.done) {
		status, result, progress = "FIN", "OK", "100"
		if j.fail {
			result = "FAIL"
		}
	}
	fmt.Fprintf(w, `<response status="success"><result><job><id>%d</id><user>%s</user><type>Commit</type><status>%s</status><result>%s</result><progress>%s</progress></job></result></response>`,
		j.id, panUser, status, result, progress)
	if status == "FIN" && j.apply != nil {
		p.apply(j)
	}
}

// apply makes a commit's configuration the running one and, when the
// management interface's certificate changed, restarts the web server.
func (p *paloAlto) apply(j *panJob) {
	if j.applied {
		return
	}
	j.applied = true
	if j.stop != nil {
		j.stop() // it takes effect now
	}
	old := p.running
	p.running = *j.apply
	now := p.running.certs[p.running.profiles[panProfile]]
	was := old.certs[old.profiles[panProfile]]
	if len(now.Certificate) == 0 || now.PrivateKey == nil {
		return
	}
	if len(was.Certificate) > 0 && string(was.Certificate[0]) == string(now.Certificate[0]) {
		return
	}
	p.e.web.serve(now)
}
