package fakedev

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"
)

// The DataPower fake's fixed settings.
const (
	dpUser     = "admin"
	dpPassword = "certpush-fake"
	dpProfile  = "fake-gui"
)

// Written from these public documents:
//   - https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=interface-samples-that-use-rest-management (objects, properties, saving, deleting)
//   - https://www.ibm.com/support/pages/part-2-configuration-management (creating, reading and deleting objects, changing one property)
//   - https://www.ibm.com/support/pages/part-3-file-and-directory-management (creating, listing and deleting files)
//   - https://www.ibm.com/support/pages/steps-update-custom-certificate-used-datapower-webgui-web-management-service-ova-or-standalonephysical-datapower
//
// The text it answers is this fake's own, apart from the short confirmation
// of a saved configuration, which the provider looks for. The documents word
// the other confirmations in more than one way, so nothing may depend on them.
//
// What the documents leave open:
//   - Whether a reference comes back as an object or as text: both, by variant.
//   - Whether the web management service restarts for new credentials: here it does in the variant text only.
//   - How a listing shows several files: as a list, where one is shown as in the documents.
//   - What reading an object that isn't there answers: here HTTP 404.
//   - Whether something still in use can be deleted: here it can't.
//   - What an object without a readable file answers: here HTTP 400, where the real one may take it and report it as down.
//   - Which keys and certificates an object may have: here all that can be read; with the fault picky no Ed25519 key, and no certificate outside of its dates.
//   - What a restart brings back: the objects and settings that were saved last. Files don't need to be saved.
func init() {
	register(Info{
		Name:     "datapower",
		Variants: []string{"object", "text"},
		Verified: true,
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"read-only", "the user may look at everything and change nothing (HTTP 403)"},
			{"picky", "an object for an Ed25519 key, or for a certificate that has expired or isn't valid yet, is refused (HTTP 400)"},
			{"import", "a certificate object can't be made (HTTP 400)"},
			{"file-lost", "a file is answered as made, but isn't there"},
			{"object-lost", "an object is answered as made, but isn't there"},
			{"undeletable", "a deleted object or file is answered as gone, but is still there"},
			{"commit", "the TLS profile can't be changed (HTTP 400)"},
			{"commit-cut", "the TLS profile is changed, but the connection drops before the answer"},
			{"not-served", "the TLS profile is changed, but the old certificate is still served"},
			{"save", "the configuration can't be saved"},
			{"shared-profile", "the REST interface uses the same TLS profile"},
			{"others", "somebody else changes the TLS profile in the middle of the run"},
		},
	}, newDataPower)
}

type dataPower struct {
	e   *Fake
	gui *webServer

	mu    sync.Mutex
	files map[string][]byte
	dpConfig
	saved dpConfig // what a restart brings back
}

// dpConfig is what SaveConfig saves.
type dpConfig struct {
	objects map[string]map[string]any // kind/name -> properties
	idcred  string
	pairs   map[string]tls.Certificate // by identification credentials
}

// clone copies the maps. An object's own properties never change.
func (c dpConfig) clone() dpConfig {
	return dpConfig{maps.Clone(c.objects), c.idcred, maps.Clone(c.pairs)}
}

func newDataPower(e *Fake) (model, error) {
	first, err := factoryCert("datapower-first")
	if err != nil {
		return nil, err
	}
	d := &dataPower{e: e, files: map[string][]byte{}, dpConfig: dpConfig{objects: map[string]map[string]any{}, idcred: "theirs",
		pairs: map[string]tls.Certificate{"theirs": first, "somebody-elses": first}}}
	d.saved = d.clone()
	d.gui, err = e.listen(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "certpush DataPower fake: web management")
	}), first)
	return d, err
}

// reboot brings back what was saved last.
func (d *dataPower) reboot() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dpConfig = d.saved.clone()
	d.gui.swap(d.pairs[d.idcred])
}

func (d *dataPower) env(url string) []string {
	return []string{"CERTPUSH_DATAPOWER_URL=" + url, "CERTPUSH_DATAPOWER_USERNAME=" + dpUser, "CERTPUSH_DATAPOWER_PASSWORD=" + dpPassword,
		"CERTPUSH_DATAPOWER_CA_FILE=" + d.e.trustFile, "CERTPUSH_DATAPOWER_PROFILE=" + dpProfile,
		"CERTPUSH_DATAPOWER_VERIFY_ADDR=" + d.gui.addr, "CERTPUSH_DATAPOWER_ALLOW_SAVE_DEFAULT=true"}
}

func (d *dataPower) ref(name string) any {
	if d.e.opt.Variant == "text" {
		return name
	}
	return map[string]string{"value": name, "href": "/fake/" + name}
}

func dpFail(w http.ResponseWriter, status int, why string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": []string{"fake: " + why}})
}

// value reads a reference in either form.
func dpValue(v any) string {
	if m, ok := v.(map[string]any); ok {
		v = m["value"]
	}
	s, _ := v.(string)
	return s
}

func (d *dataPower) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	d.e.log.printf("%s %s", r.Method, r.URL.Path)
	if user, pass, _ := r.BasicAuth(); user != dpUser || pass != dpPassword || d.e.flt.on("login") {
		dpFail(w, http.StatusUnauthorized, "login refused")
		return
	}
	if r.Method != http.MethodGet && d.e.flt.on("read-only") {
		dpFail(w, http.StatusForbidden, "this user may not change anything")
		return
	}
	data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var in map[string]any
	if (r.Method == http.MethodPost || r.Method == http.MethodPut) && json.Unmarshal(data, &in) != nil {
		dpFail(w, http.StatusBadRequest, "not readable JSON")
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	send := func(status int, v map[string]any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	const config = "/mgmt/config/default/"
	const store = "/mgmt/filestore/default/cert"
	const idcred = config + "SSLServerProfile/" + dpProfile + "/Idcred"
	switch r.Method + " " + r.URL.Path {
	case "GET " + config + "WebGUI/WebGUI-Settings":
		send(http.StatusOK, map[string]any{"WebGUI": map[string]any{"SSLServerConfigType": "server", "SSLServer": d.ref(dpProfile)}})
	case "GET " + config + "RestMgmtInterface/RestMgmt-Settings":
		p := "fake-rest"
		if d.e.flt.on("shared-profile") {
			p = dpProfile
		}
		send(http.StatusOK, map[string]any{"RestMgmtInterface": map[string]any{"SSLServerConfigType": "server", "SSLServer": d.ref(p)}})
	case "GET " + idcred:
		send(http.StatusOK, map[string]any{"Idcred": d.ref(d.idcred)})
	case "PUT " + idcred:
		d.choose(w, dpValue(in["Idcred"]))
	case "POST " + store:
		f, _ := in["file"].(map[string]any)
		name, _ := f["name"].(string)
		text, _ := f["content"].(string)
		b, err := base64.StdEncoding.DecodeString(text)
		if name == "" || strings.Contains(name, "/") || err != nil || len(b) == 0 {
			dpFail(w, http.StatusBadRequest, "a file needs a name and base64 content")
			return
		}
		if _, have := d.files[name]; have {
			dpFail(w, http.StatusConflict, "file exists")
			return
		}
		if !d.e.flt.on("file-lost") {
			d.files[name] = b
		}
		send(http.StatusCreated, d.made(name))
	case "GET " + store:
		var list []any
		for name, b := range d.files {
			list = append(list, map[string]any{"name": name, "size": len(b), "href": store + "/" + name})
		}
		at := map[string]any{"name": "cert:", "href": store}
		switch len(list) {
		case 0:
		case 1:
			at["file"] = list[0]
		default:
			at["file"] = list
		}
		send(http.StatusOK, map[string]any{"filestore": map[string]any{"location": at}})
	case "POST /mgmt/actionqueue/default":
		if _, ok := in["SaveConfig"]; !ok {
			dpFail(w, http.StatusBadRequest, "unknown action")
			return
		}
		if d.e.flt.on("save") {
			send(http.StatusOK, map[string]any{"SaveConfig": "fake: not saved"})
			return
		}
		d.saved = d.clone()
		send(http.StatusOK, map[string]any{"SaveConfig": "Operation completed."})
	default:
		if name, ok := strings.CutPrefix(r.URL.Path, store+"/"); ok && r.Method == http.MethodDelete && d.files[name] != nil {
			if d.used("cert:///" + name) {
				dpFail(w, http.StatusConflict, "file is in use")
				return
			}
			if !d.e.flt.on("undeletable") {
				delete(d.files, name)
			}
			send(http.StatusOK, map[string]any{"result": "fake: gone"})
			return
		}
		path, ok := strings.CutPrefix(r.URL.Path, config)
		kind, name, one := strings.Cut(path, "/")
		o := d.objects[path]
		switch {
		case !ok || !strings.HasPrefix(kind, "Crypto") || !one && r.Method != http.MethodPost:
			dpFail(w, http.StatusNotFound, "unknown path")
		case r.Method == http.MethodPost && !one:
			o, _ := in[kind].(map[string]any)
			if why := d.create(kind, o); why != "" {
				dpFail(w, http.StatusBadRequest, why)
				return
			}
			send(http.StatusCreated, d.made(o["name"].(string)))
		case o == nil:
			dpFail(w, http.StatusNotFound, "no such object")
		case r.Method == http.MethodGet:
			out := map[string]any{}
			for k, v := range o {
				if k == "Key" || k == "Certificate" {
					v = d.ref(dpValue(v))
				}
				out[k] = v
			}
			send(http.StatusOK, map[string]any{kind: out})
		case r.Method == http.MethodDelete && (name == d.idcred || d.used(name)):
			dpFail(w, http.StatusConflict, "object is in use")
		case r.Method == http.MethodDelete:
			if !d.e.flt.on("undeletable") {
				delete(d.objects, path)
				delete(d.pairs, name)
			}
			send(http.StatusOK, map[string]any{"result": "fake: gone"})
		default:
			dpFail(w, http.StatusNotFound, "unknown request")
		}
	}
}

// made is the answer for a new file or object: under its name in one
// variant, under "result" in the other, as the documents have both.
func (d *dataPower) made(name string) map[string]any {
	if d.e.opt.Variant == "text" {
		return map[string]any{"result": "fake: made " + name}
	}
	return map[string]any{name: "fake: made"}
}

// used says whether an object refers to the name.
func (d *dataPower) used(name string) bool {
	for _, o := range d.objects {
		for _, k := range []string{"Filename", "Key", "Certificate"} {
			if dpValue(o[k]) == name {
				return true
			}
		}
		cas, _ := o["CA"].([]any)
		for _, ca := range cas {
			if dpValue(ca) == name {
				return true
			}
		}
	}
	return false
}

func (d *dataPower) file(kind, name string) []byte {
	path, _ := d.objects[kind+"/"+name]["Filename"].(string)
	return d.files[strings.TrimPrefix(path, "cert:///")]
}

// create adds a key, certificate or identification credentials object.
func (d *dataPower) create(kind string, o map[string]any) string {
	name, _ := o["name"].(string)
	if name == "" {
		return "a name is needed"
	}
	if d.objects[kind+"/"+name] != nil {
		return "object exists"
	}
	switch kind {
	case "CryptoKey", "CryptoCertificate":
		if kind == "CryptoCertificate" && d.e.flt.on("import") {
			return "refused by the import fault"
		}
		d.objects[kind+"/"+name] = o
		certs, rest := splitPEM(d.file(kind, name))
		if kind == "CryptoCertificate" && len(certs) != 1 || kind == "CryptoKey" && len(rest) != 1 {
			delete(d.objects, kind+"/"+name)
			return "not one readable key or certificate"
		}
		if d.e.flt.on("picky") && dpOdd(append(certs, rest...)[0]) {
			delete(d.objects, kind+"/"+name)
			return "a kind of key or dates that it doesn't take"
		}
		if d.e.flt.on("object-lost") {
			delete(d.objects, kind+"/"+name)
		}
		return ""
	case "CryptoIdentCred":
		bundle := d.file("CryptoCertificate", dpValue(o["Certificate"]))
		cas, _ := o["CA"].([]any)
		for _, ca := range cas {
			f := d.file("CryptoCertificate", dpValue(ca))
			if f == nil {
				return "no such CA certificate object"
			}
			bundle = append(append([]byte{}, bundle...), f...)
		}
		pair, err := tls.X509KeyPair(bundle, d.file("CryptoKey", dpValue(o["Key"])))
		if err != nil {
			return "no such objects, or the key belongs to another certificate"
		}
		d.objects[kind+"/"+name], d.pairs[name] = o, pair
		if d.e.flt.on("others") {
			d.idcred = "somebody-elses"
		}
		return ""
	}
	return "unknown kind of object"
}

// dpOdd says whether this is what the fault picky refuses.
func dpOdd(b *pem.Block) bool {
	if c, err := x509.ParseCertificate(b.Bytes); err == nil {
		return time.Now().Before(c.NotBefore) || time.Now().After(c.NotAfter)
	}
	key, _ := x509.ParsePKCS8PrivateKey(b.Bytes)
	_, odd := key.(ed25519.PrivateKey)
	return odd
}

// choose gives the web management service other credentials.
func (d *dataPower) choose(w http.ResponseWriter, name string) {
	pair, ok := d.pairs[name]
	if !ok || d.e.flt.on("commit") {
		dpFail(w, http.StatusBadRequest, "can't use these credentials")
		return
	}
	d.idcred = name
	switch {
	case d.e.flt.on("not-served"):
	case d.e.opt.Variant == "text":
		d.gui.serve(pair)
	default:
		d.gui.swap(pair)
	}
	if d.e.flt.on("commit-cut") {
		cut(w)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"Idcred": "fake: changed"})
}
