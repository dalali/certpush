package fakedev

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
)

// The NetScaler fake's fixed settings.
const (
	nsUser     = "certpush"
	nsPassword = "certpush-fake"
	nsPair     = "www"
	nsDir      = "/nsconfig/ssl"
)

// NITRO's numbers for what went wrong.
const (
	nsNoResource  = 258
	nsNoRights    = 269
	nsExists      = 273
	nsBadArgument = 278
	nsNoLogin     = 354
	nsBadCert     = 1536
	nsBadKey      = 1537
	nsNoMatch     = 1538
	nsNoPair      = 1540
	nsLinkToSelf  = 1543
	nsNotLinked   = 1545
	nsNotIssuer   = 1548
	nsLinked      = 1597
)

// Written from these public documents:
//   - https://developer-docs.netscaler.com/us/en/adc-nitro-api/current-release/api-reference/configuration/systemfile.html (upload, list and delete a file; the fields, with the content in Base64; 201 for an upload and 200 for the others)
//   - https://developer-docs.netscaler.com/us/en/adc-nitro-api/current-release/api-reference/configuration/nsconfig.html (save with action=save; 200)
//   - https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/api-reference/configuration/sslcertkey.html (add, change with action=update, link, unlink, get; their fields; 201 for add and 200 for the others; 4xx for general errors and 5xx for NetScaler's own)
//   - https://citrix-landing-page.readthedocs-hosted.com/projects/netscaler-nitro-api/en/10.5/error-messages/base-errors/base-errors (the numbers below 1000)
//   - https://citrix-landing-page.readthedocs-hosted.com/projects/netscaler-nitro-api/en/11.1/error-messages/ssl-errors/ssl-errors (the numbers from 1536 on)
//   - https://docs.netscaler.com/us/en/citrix-adc/13-1/ssl/ssl-certificates/install-link-and-update-certificates.html (linking a certificate to its issuer's)
//   - https://support.citrix.com/external/article/CTX117284/errorresource-already-exists-when-instal.html (no two certificates with the same serial number from one CA)
//
// The rest isn't in those documents. These are this fake's own assumptions,
// and a test that passes with them says nothing about the product:
//   - A file that is uploaded under a name that is there is refused. The
//     documents have an override parameter and don't describe it.
//   - A pair can't be added when any other pair has a certificate with the
//     same issuer and serial number, whatever that pair's name.
//   - A new certificate keeps the pair's link, so the virtual server sends
//     the old issuer until the pair is linked again.
//   - A pair without a key is read back with an empty key. In the
//     short-records variant the field is left out. The documents don't say
//     that a field that is left out means "no key", so certpush may not
//     take it for that.
//   - The saved configuration is the list of pairs as it was at the last
//     save. A restart brings back that list, read from the files it names.
//     A pair whose files are gone is gone too, and files always stay.
//   - Which number goes with which mistake, where the lists of numbers
//     leave a choice, and the faults of the list below.
//   - The words of errors.
func init() {
	register(Info{
		Name:     "netscaler",
		Variants: []string{"", "short-records"},
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"read-only", "the user may look but not change anything (HTTP 403)"},
			{"upload", "file uploads fail"},
			{"import", "updating the certificate-key pair is refused"},
			{"import-cut", "the pair is updated, but the connection drops before the answer"},
			{"import-not-taken", "the connection drops before the pair is updated"},
			{"import-garbled", "the pair is not updated, and a proxy answers instead (HTTP 502, no NITRO answer)"},
			{"intermediate", "adding another certificate-key pair is refused"},
			{"link", "linking is refused"},
			{"save", "saving the configuration fails"},
			{"delete", "files can't be deleted"},
			{"no-details", "a pair is read back without its files"},
		},
	}, newNetScaler)
}

// nsKey is a certificate-key pair.
type nsKey struct {
	cert, key, link string
	pair            tls.Certificate // the leaf, and its key if it has one
	leaf            *x509.Certificate
}

type netScaler struct {
	e  *Fake
	vs *webServer // the virtual server that nsPair is bound to

	mu           sync.Mutex
	files        map[string][]byte
	pairs, saved map[string]nsKey
}

func newNetScaler(e *Fake) (model, error) {
	n := &netScaler{e: e, files: map[string][]byte{}, pairs: map[string]nsKey{}}
	// The pair that is renewed, and one of somebody else's.
	for _, name := range []string{nsPair, "intranet"} {
		first, err := factoryCert("netscaler-" + name)
		if err != nil {
			return nil, err
		}
		key, err := x509.MarshalPKCS8PrivateKey(first.PrivateKey)
		if err != nil {
			return nil, err
		}
		crt := name + ".crt"
		n.files[crt] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first.Certificate[0]})
		n.files[name+".key"] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
		k, code := n.read(crt, name+".key")
		if code != 0 {
			return nil, fmt.Errorf("fakedev: netscaler: code %d", code)
		}
		n.pairs[name] = k
	}
	n.saved = maps.Clone(n.pairs)
	var err error
	n.vs, err = e.listen(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "certpush NetScaler fake: a virtual server")
	}), n.pairs[nsPair].pair)
	return n, err
}

func (n *netScaler) env(url string) []string {
	return []string{"CERTPUSH_NETSCALER_URL=" + url, "CERTPUSH_NETSCALER_USERNAME=" + nsUser,
		"CERTPUSH_NETSCALER_PASSWORD=" + nsPassword, "CERTPUSH_NETSCALER_CERTKEY=" + nsPair,
		"CERTPUSH_NETSCALER_VERIFY_ADDR=" + n.vs.addr, "CERTPUSH_NETSCALER_INSECURE=true"}
}

// read makes a pair of two files. An issuer's has no key.
func (n *netScaler) read(crt, key string) (nsKey, int) {
	crt, key = strings.TrimPrefix(crt, nsDir+"/"), strings.TrimPrefix(key, nsDir+"/")
	data, ok := n.files[crt]
	if !ok {
		return nsKey{}, nsNoResource
	}
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nsKey{}, nsBadCert
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nsKey{}, nsBadCert
	}
	k := nsKey{cert: crt, key: key, leaf: leaf, pair: tls.Certificate{Certificate: [][]byte{b.Bytes}}}
	if key == "" {
		return k, 0
	}
	data, ok = n.files[key]
	if !ok {
		return nsKey{}, nsNoResource
	}
	if kb, _ := pem.Decode(data); kb == nil || !strings.HasSuffix(kb.Type, "PRIVATE KEY") || kb.Type == "ENCRYPTED PRIVATE KEY" {
		return nsKey{}, nsBadKey
	}
	// Only the first certificate of the file counts.
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(b), data)
	if err != nil {
		return nsKey{}, nsNoMatch
	}
	k.pair.PrivateKey = pair.PrivateKey
	return k, 0
}

// apply gives the virtual server its pair with the certificates it is linked
// to.
func (n *netScaler) apply() {
	k, ok := n.pairs[nsPair]
	if !ok {
		return
	}
	c := tls.Certificate{Certificate: slices.Clone(k.pair.Certificate), PrivateKey: k.pair.PrivateKey}
	for seen := map[string]bool{nsPair: true}; k.link != "" && !seen[k.link]; {
		seen[k.link] = true
		k = n.pairs[k.link]
		c.Certificate = append(c.Certificate, k.leaf.Raw)
	}
	n.vs.swap(c)
}

func (n *netScaler) reboot() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pairs = map[string]nsKey{}
	for name, was := range n.saved {
		if k, code := n.read(was.cert, was.key); code == 0 {
			k.link = was.link
			n.pairs[name] = k
		}
	}
	for name, k := range n.pairs {
		if _, ok := n.pairs[k.link]; !ok {
			k.link = ""
			n.pairs[name] = k
		}
	}
	if _, ok := n.pairs[nsPair]; !ok {
		// Nothing is bound to the virtual server any more.
		none, err := factoryCert("netscaler-nothing-bound")
		if err == nil {
			n.vs.swap(none)
		}
		return
	}
	n.apply()
}

func (n *netScaler) inventory() (ours int, others []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	own := func(s string) bool { return strings.HasPrefix(s, nsPair+"-") || strings.HasPrefix(s, "certpush-") }
	for name := range n.files {
		if own(name) {
			ours++
		} else {
			others = append(others, "file "+name)
		}
	}
	for name := range n.pairs {
		if own(name) {
			ours++
		} else {
			others = append(others, "pair "+name)
		}
	}
	return ours, others
}

func nsAnswer(w http.ResponseWriter, status, code int, msg string, more map[string]any) {
	out := map[string]any{"errorcode": code, "message": "fake: " + msg, "severity": "NONE"}
	if code != 0 {
		out["severity"] = "ERROR"
	}
	maps.Copy(out, more)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

// nsRecord is what reading a pair gives.
func nsRecord(name string, k nsKey, short bool) map[string]any {
	out := map[string]any{"certkey": name, "cert": k.cert, "key": k.key}
	if k.key == "" && short {
		delete(out, "key")
	}
	if k.link != "" {
		out["linkcertkeyname"] = k.link
	}
	return out
}

// nsLabel names a request in the log. The log has only the words below, since
// an address can hold anything.
func nsLabel(r *http.Request, res, action string) string {
	kind, _, _ := strings.Cut(res, "/")
	switch what := r.Method + " " + kind; what {
	case "GET systemfile", "POST systemfile", "DELETE systemfile", "GET sslcertkey":
		return what
	case "POST sslcertkey", "POST nsconfig":
		switch action {
		case "":
			return what
		case "update", "link", "unlink", "save":
			return what + " " + action
		}
	}
	return "a request it doesn't know"
}

func (n *netScaler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	res := strings.TrimPrefix(r.URL.Path, "/nitro/v1/config/")
	action := r.URL.Query().Get("action")
	n.e.log.printf("%s", nsLabel(r, res, action))
	if r.Header.Get("X-NITRO-USER") != nsUser || r.Header.Get("X-NITRO-PASS") != nsPassword || n.e.flt.on("login") {
		nsAnswer(w, http.StatusUnauthorized, nsNoLogin, "the login is refused", nil)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		nsAnswer(w, http.StatusBadRequest, nsBadArgument, "half a request", nil)
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	kind, name, _ := strings.Cut(res, "/")
	if r.Method == http.MethodGet {
		n.get(w, r, kind, name)
		return
	}
	// 403 and this number for a user without the rights to a command.
	if n.e.flt.on("read-only") {
		nsAnswer(w, http.StatusForbidden, nsNoRights, "this user may not change anything", nil)
		return
	}
	fail := func(code int, msg string) { nsAnswer(w, 599, code, msg, nil) }
	if r.Method == http.MethodDelete && kind == "systemfile" {
		if _, ok := n.files[name]; !ok || r.URL.Query().Get("args") != "filelocation:"+nsDir || n.e.flt.on("delete") {
			fail(nsNoResource, "no such file")
			return
		}
		delete(n.files, name)
		nsAnswer(w, http.StatusOK, 0, "done", nil)
		return
	}
	var body map[string]map[string]any
	if r.Method != http.MethodPost || name != "" || json.Unmarshal(data, &body) != nil || body[kind] == nil {
		nsAnswer(w, http.StatusBadRequest, nsBadArgument, "not a request it knows", nil)
		return
	}
	arg := func(k string) string { s, _ := body[kind][k].(string); return s }
	switch kind + " " + action {
	case "systemfile ":
		file := arg("filename")
		text, err := base64.StdEncoding.DecodeString(arg("filecontent"))
		switch {
		case n.e.flt.on("upload"):
			fail(nsBadArgument, "refused by the upload fault")
		case file == "" || path.Base(file) != file || arg("filelocation") != nsDir || arg("fileencoding") != "BASE64" || err != nil:
			fail(nsBadArgument, "not a file")
		case n.files[file] != nil:
			fail(nsExists, "a file of that name is there")
		default:
			n.files[file] = text
			nsAnswer(w, http.StatusCreated, 0, "done", nil)
		}
	case "nsconfig save":
		if n.e.flt.on("save") {
			fail(nsBadArgument, "refused by the save fault")
			return
		}
		n.saved = maps.Clone(n.pairs)
		nsAnswer(w, http.StatusOK, 0, "done", nil)
	case "sslcertkey ", "sslcertkey update", "sslcertkey link", "sslcertkey unlink":
		if code, msg := n.change(action, arg("certkey"), arg, body[kind]["nodomaincheck"] == true); code == nsCut {
			cut(w)
			return
		} else if code == nsGarbled {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, "<p>fake: a proxy's page</p>")
			return
		} else if code != 0 {
			fail(code, msg)
			return
		}
		n.apply()
		if action == "update" && n.e.flt.on("import-cut") {
			cut(w)
			return
		}
		nsAnswer(w, map[bool]int{true: http.StatusCreated, false: http.StatusOK}[action == ""], 0, "done", nil)
	default:
		nsAnswer(w, http.StatusBadRequest, nsBadArgument, "not a command it knows", nil)
	}
}

// Not NITRO's numbers: change returns them for a break in the connection
// and for somebody else's answer.
const (
	nsCut     = -1
	nsGarbled = -2
)

// change does one command on certificate-key pairs; the caller holds n.mu.
func (n *netScaler) change(action, name string, arg func(string) string, anyDomain bool) (code int, msg string) {
	old, have := n.pairs[name]
	switch {
	case name == "":
		return nsBadArgument, "a pair needs a name"
	case action != "" && !have:
		return nsNoPair, "no such pair"
	case action == "" && have:
		return nsExists, "a pair of that name is there"
	case action == "" && n.e.flt.on("intermediate"):
		return nsBadCert, "refused by the intermediate fault"
	case action == "link" && n.e.flt.on("link"):
		return nsNotIssuer, "refused by the link fault"
	}
	if action == "update" {
		switch {
		case n.e.flt.on("import"):
			return nsBadCert, "refused by the import fault"
		case n.e.flt.on("import-not-taken"):
			return nsCut, ""
		case n.e.flt.on("import-garbled"):
			return nsGarbled, ""
		}
	}
	switch action {
	case "", "update":
		k, code := n.read(arg("cert"), arg("key"))
		if code != 0 {
			return code, "the files don't make a pair"
		}
		if action == "" {
			for _, o := range n.pairs {
				if bytes.Equal(o.leaf.RawIssuer, k.leaf.RawIssuer) && o.leaf.SerialNumber.Cmp(k.leaf.SerialNumber) == 0 {
					return nsExists, "another pair has this certificate"
				}
			}
		} else if !anyDomain && k.leaf.Subject.CommonName != old.leaf.Subject.CommonName {
			return nsBadArgument, "the new certificate is for another name"
		}
		k.link = old.link
		n.pairs[name] = k
	case "link":
		to := arg("linkcertkeyname")
		issuer, ok := n.pairs[to]
		switch {
		case old.link != "":
			return nsLinked, "it is linked already"
		case !ok:
			return nsNoPair, "no such issuer"
		case to == name:
			return nsLinkToSelf, "a certificate can't be its own issuer"
		case old.leaf.CheckSignatureFrom(issuer.leaf) != nil:
			return nsNotIssuer, "that one didn't issue it"
		}
		old.link = to
		n.pairs[name] = old
	case "unlink":
		if old.link == "" {
			return nsNotLinked, "it isn't linked"
		}
		old.link = ""
		n.pairs[name] = old
	}
	return 0, ""
}

func (n *netScaler) get(w http.ResponseWriter, r *http.Request, kind, name string) {
	switch {
	case kind == "systemfile" && name == "" && r.URL.Query().Get("args") == "filelocation:"+nsDir:
		list := []map[string]any{}
		for f := range n.files {
			list = append(list, map[string]any{"filename": f, "filelocation": nsDir})
		}
		nsAnswer(w, http.StatusOK, 0, "done", map[string]any{kind: list})
	case kind == "sslcertkey":
		list := []map[string]any{}
		for c, k := range n.pairs {
			if name != "" && c != name {
				continue
			}
			rec := nsRecord(c, k, n.e.opt.Variant == "short-records")
			if n.e.flt.on("no-details") {
				delete(rec, "cert")
				delete(rec, "key")
			}
			list = append(list, rec)
		}
		if name != "" && len(list) == 0 {
			nsAnswer(w, 599, nsNoPair, "no such pair", nil)
			return
		}
		nsAnswer(w, http.StatusOK, 0, "done", map[string]any{kind: list})
	default:
		nsAnswer(w, http.StatusBadRequest, nsBadArgument, "nothing to read there", nil)
	}
}
