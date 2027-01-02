package fakedev

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The Kemp fake's fixed settings.
const (
	kempUser     = "bal"
	kempPassword = "certpush-fake"
	kempKey      = "certpush-fake-api-key"
	kempCert     = "www"
)

// Written from these public documents:
//   - https://docs.progress.com/bundle/loadmaster-technical-note-restful-api-programmer-guide-ga/page/Add-a-Certificate.html
//   - https://docs.progress.com/bundle/loadmaster-configuration-guide-web-user-interface-wui-ga/page/Intermediate-Certificates.html (their names)
//   - https://docs.progress.com/bundle/loadmaster-feature-description-ssl-accelerated-services-ltsf/page/Importing-Intermediate-Certificates.html (the chain is built from them)
//   - https://github.com/Keyfactor/kemp-orchestrator (Apache 2.0: replace=1 for a certificate that is there, addintermediate, readintermediate and where its answer has the certificate, listcert and where its answer has the names, and that an intermediate can't be replaced)
//
// What they leave open:
//   - The words of errors and which HTTP code goes with them: here 422 and this fake's own words.
//   - What replace=1 does for a name that isn't there: here it is refused, the stricter of the two.
//   - Whether a virtual service needs a moment to pick up a replaced certificate: here it doesn't.
//   - What a restart does: here nothing is lost.
//   - What is left of an upload that a power cut ends: with the fault power-cut, a certificate that can't be read. The list of certificates then begins with plain text, and nothing is served until that certificate is replaced.
//   - Whether names with other characters are refused by the API as in the web interface: here they are.
func init() {
	register(Info{
		Name:     "kemp",
		Variants: []string{"apikey", "password"},
		Faults: []Fault{
			{"login", "the API key or login is refused (HTTP 401)"},
			{"import", "the certificate is refused"},
			{"intermediate", "intermediates are refused"},
			{"other-intermediate", "another certificate has the name of every intermediate"},
			{"api-off", "the API is switched off (HTTP 404)"},
			{"power-cut", "the power goes in the middle of the upload, which leaves a certificate that can't be read"},
			{"cut", "the certificate is replaced, but the connection drops before the answer"},
		},
	}, newKemp)
}

type kemp struct {
	e  *Fake
	vs *webServer // a virtual service that uses kempCert

	mu    sync.Mutex
	certs map[string]tls.Certificate // the leaf and its key
	icas  map[string]*x509.Certificate
	torn  string // the name of a certificate that can't be read
}

func newKemp(e *Fake) (model, error) {
	first, err := factoryCert("kemp-virtual-service")
	if err != nil {
		return nil, err
	}
	k := &kemp{e: e, certs: map[string]tls.Certificate{kempCert: first}, icas: map[string]*x509.Certificate{}}
	k.vs, err = e.listen(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "certpush Kemp fake: a virtual service")
	}), first)
	return k, err
}

func (k *kemp) env(url string) []string {
	env := []string{"CERTPUSH_KEMP_URL=" + url, "CERTPUSH_KEMP_CERT_NAME=" + kempCert,
		"CERTPUSH_KEMP_HTTPS_ADDR=" + k.vs.addr, "CERTPUSH_KEMP_INSECURE=true"}
	if k.e.opt.Variant == "password" {
		return append(env, "CERTPUSH_KEMP_USERNAME="+kempUser, "CERTPUSH_KEMP_PASSWORD="+kempPassword)
	}
	return append(env, "CERTPUSH_KEMP_API_KEY="+kempKey)
}

func (k *kemp) inventory() (ours int, others []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for n := range k.icas {
		if strings.HasPrefix(n, "certpush") {
			ours++
		} else {
			others = append(others, "intermediate "+n)
		}
	}
	for n := range k.certs {
		others = append(others, "certificate "+n)
	}
	return ours, others
}

func kempWrite(w http.ResponseWriter, code int, stat, tag, msg string) {
	w.WriteHeader(code)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="ISO-8859-1"?><Response stat="%d" code="%s"><%s>%s</%s></Response>`, code, stat, tag, msg, tag)
}

func (k *kemp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/xml")
	q := r.URL.Query()
	name := q.Get("cert")
	k.e.log.printf("%s %s cert=%q replace=%q", r.Method, r.URL.Path, name, q.Get("replace"))
	user, pass, _ := r.BasicAuth()
	if (q.Get("apikey") != kempKey && (user != kempUser || pass != kempPassword)) || k.e.flt.on("login") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if k.e.flt.on("api-off") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	fail := func(msg string) { kempWrite(w, http.StatusUnprocessableEntity, "fail", "Error", "fake: "+msg) }
	data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	k.mu.Lock()
	defer k.mu.Unlock()
	reads := r.URL.Path == "/access/readintermediate" || r.URL.Path == "/access/listcert"
	if want := map[bool]string{true: http.MethodGet, false: http.MethodPost}[reads]; r.Method != want {
		fail("the method is " + want)
		return
	}
	switch r.URL.Path {
	case "/access/addcert":
		if _, have := k.certs[name]; name == "" || (have && q.Get("replace") != "1") {
			fail("the name is missing or already exists")
			return
		} else if !have && q.Get("replace") == "1" {
			fail("no certificate of that name to replace")
			return
		}
		if k.e.flt.on("import") {
			fail("refused by the import fault")
			return
		}
		pair, err := tls.X509KeyPair(data, data)
		if err != nil {
			fail("not a certificate with its key")
			return
		}
		if k.e.flt.on("power-cut") {
			k.torn = name
			k.vs.swap()
			cut(w)
			return
		}
		pair.Certificate = pair.Certificate[:1]
		k.certs[name] = pair
		if k.torn == name {
			k.torn = ""
		}
	case "/access/listcert":
		if k.torn != "" {
			// A refusal inside an HTTP 200, behind a line of plain text.
			fmt.Fprint(w, "fake: one of them can't be read\n", `<?xml version="1.0" encoding="ISO-8859-1"?><Response stat="422" code="fail"><Error>fake: no list</Error></Response>`)
			return
		}
		var b strings.Builder
		for _, n := range slices.Sorted(maps.Keys(k.certs)) {
			fmt.Fprintf(&b, "<cert><name>%s</name><type>fake</type></cert>", html.EscapeString(n))
		}
		fmt.Fprintf(w, `<?xml version="1.0" encoding="ISO-8859-1"?><Response stat="200" code="ok"><Success><Data>%s</Data></Success></Response>`, b.String())
		return
	case "/access/readintermediate":
		var der []byte
		if c := k.icas[name]; c != nil {
			der = c.Raw
		}
		if k.e.flt.on("other-intermediate") {
			other, err := factoryCert("somebody-elses-ca")
			if err != nil {
				fail(err.Error())
				return
			}
			der = other.Certificate[0]
		}
		if der == nil {
			fail("no such intermediate")
			return
		}
		fmt.Fprintf(w, `<?xml version="1.0" encoding="ISO-8859-1"?><Response stat="200" code="ok"><Success><Data><certificate>%s</certificate></Data></Success></Response>`,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		return
	case "/access/addintermediate":
		if k.e.flt.on("other-intermediate") {
			fail("already exists")
			return
		}
		if !kempName.MatchString(name) {
			fail("a name has 1 to 32 letters")
			return
		}
		if _, have := k.icas[name]; have {
			fail("already exists")
			return
		}
		b, _ := pem.Decode(data)
		if b == nil || k.e.flt.on("intermediate") {
			fail("not a readable certificate")
			return
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			fail("not a readable certificate")
			return
		}
		k.icas[name] = c
	default:
		fail("unknown command " + strings.TrimPrefix(r.URL.Path, "/access/"))
		return
	}
	if k.torn != kempCert {
		k.vs.swap(withIssuers(k.certs[kempCert], k.icas))
	}
	if k.e.flt.on("cut") && r.URL.Path == "/access/addcert" {
		cut(w)
		return
	}
	kempWrite(w, http.StatusOK, "ok", "Success", "fake: done")
}

var kempName = regexp.MustCompile(`^[A-Za-z]{1,32}$`)
