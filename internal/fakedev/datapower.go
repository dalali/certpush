package fakedev

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

// The DataPower fake's fixed settings.
const (
	dpUser     = "admin"
	dpPassword = "certpush-fake"
	dpProfile  = "fake-gui"
)

// Written from these public documents:
//   - https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=interface-samples-that-use-rest-management (objects, properties, saving)
//   - https://www.ibm.com/support/pages/part-2-configuration-management (creating objects, changing one property)
//   - https://www.ibm.com/support/pages/part-3-file-and-directory-management (creating files)
//   - https://www.ibm.com/support/pages/steps-update-custom-certificate-used-datapower-webgui-web-management-service-ova-or-standalonephysical-datapower
//
// The text it answers is this fake's own, apart from the four short
// confirmations the provider looks for.
//
// What the documents leave open:
//   - Whether a reference comes back as an object or as text: both, by variant.
//   - Whether the web management service restarts for new credentials: here it does in the variant text only.
//   - What an object without a readable file answers: here HTTP 400, where the real one may take it and report it as down.
func init() {
	register(Info{
		Name:     "datapower",
		Variants: []string{"object", "text"},
		Verified: true,
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"import", "a certificate object can't be made (HTTP 400)"},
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

	mu      sync.Mutex
	files   map[string][]byte
	objects map[string]map[string]any // kind/name -> properties
	idcred  string
	pairs   map[string]tls.Certificate // by identification credentials
}

func newDataPower(e *Fake) (model, error) {
	first, err := factoryCert("datapower-first")
	if err != nil {
		return nil, err
	}
	d := &dataPower{e: e, files: map[string][]byte{}, objects: map[string]map[string]any{}, idcred: "theirs",
		pairs: map[string]tls.Certificate{"theirs": first, "somebody-elses": first}}
	d.gui, err = e.listen(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "certpush DataPower fake: web management")
	}), first)
	return d, err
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
	data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var in map[string]any
	if r.Method != http.MethodGet && json.Unmarshal(data, &in) != nil {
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
	case "POST /mgmt/filestore/default/cert":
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
		d.files[name] = b
		send(http.StatusCreated, map[string]any{name: "File has been created."})
	case "POST /mgmt/actionqueue/default":
		if _, ok := in["SaveConfig"]; !ok {
			dpFail(w, http.StatusBadRequest, "unknown action")
			return
		}
		if d.e.flt.on("save") {
			send(http.StatusOK, map[string]any{"SaveConfig": "fake: not saved"})
			return
		}
		send(http.StatusOK, map[string]any{"SaveConfig": "Operation completed."})
	default:
		kind, ok := strings.CutPrefix(r.URL.Path, config)
		if !ok || r.Method != http.MethodPost || !strings.HasPrefix(kind, "Crypto") {
			dpFail(w, http.StatusNotFound, "unknown path")
			return
		}
		o, _ := in[kind].(map[string]any)
		if why := d.create(kind, o); why != "" {
			dpFail(w, http.StatusBadRequest, why)
			return
		}
		send(http.StatusCreated, map[string]any{o["name"].(string): "Configuration has been created."})
	}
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
