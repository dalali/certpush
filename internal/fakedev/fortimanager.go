package fakedev

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"sync"
)

// The FortiManager fake's fixed settings.
const (
	fmgToken = "certpush-fake-token"
	fmgCerts = "/cli/global/system/certificate/local"
	fmgAdmin = "/cli/global/system/admin/setting"
)

// Written from these public documents:
//   - https://community.fortinet.com/fortimanager-27/technical-tip-using-fortimanager-fortianalyzer-api-113174 (requests, and a status code in every result)
//   - https://community.fortinet.com/fortimanager-27/technical-tip-api-requests-by-using-the-api-token-authentication-method-with-postman-145726 (the bearer token)
//   - https://docs.ansible.com/ansible/latest/collections/fortinet/fortimanager/fmgr_system_certificate_local_module.html (the certificate's fields)
//   - https://docs.ansible.com/ansible/latest/collections/fortinet/fortimanager/fmgr_system_admin_setting_module.html (admin_server_cert)
//
// What they leave open:
//   - Which status code goes with which failure, but for -11, no permission: 0 is success, every other number here is only "not 0".
//   - Whether the web server restarts when its certificate changes, and whether the answer still arrives: here it restarts after answering; the fault cut drops the answer, cut-answer the end of it.
//   - When a change is on the disk: at once, or too late for a power cut (the fault unsaved).
//   - Whether intermediates can be served: the provider uploads the leaf alone, and that is what is served here.
func init() {
	register(Info{
		Name:     "fortimanager",
		Verified: true,
		Faults: []Fault{
			{"login", "the API token is refused"},
			{"import", "adding a certificate is refused"},
			{"commit", "the admin setting can't be changed"},
			{"read-only", "the user may look at everything and change nothing"},
			{"locked", "the settings are locked by another administrator"},
			{"unsaved", "a restart brings back the certificate that was in use before the change"},
			{"cut", "the setting changes, but the connection drops before the answer"},
			{"cut-answer", "the setting changes, but the connection drops in the middle of the answer"},
			{"lost", "the connection drops and the setting doesn't change"},
		},
	}, func(e *Fake) (model, error) { return &fortiManager{e: e, certs: map[string]tls.Certificate{}}, nil })
}

type fortiManager struct {
	e *Fake

	mu    sync.Mutex
	certs map[string]tls.Certificate
	inUse []byte
	disk  *tls.Certificate // what a restart brings back; nil before the first change
}

// reboot serves what the disk has.
func (f *fortiManager) reboot() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disk == nil {
		f.inUse = nil
		f.e.web.swap(f.e.own)
		return
	}
	f.inUse = f.disk.Certificate[0]
	f.e.web.swap(*f.disk)
}

func (f *fortiManager) env(url string) []string {
	return []string{"CERTPUSH_FORTIMANAGER_URL=" + url, "CERTPUSH_FORTIMANAGER_TOKEN=" + fmgToken,
		"CERTPUSH_FORTIMANAGER_CA_FILE=" + f.e.trustFile, "CERTPUSH_FORTIMANAGER_ALLOW_LEAF_ONLY=true"}
}

func (f *fortiManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path != "/jsonrpc" || r.Method != http.MethodPost {
		f.e.log.printf("%s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
		return
	}
	var in struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params []struct {
			URL  string            `json:"url"`
			Data map[string]string `json:"data"`
		} `json:"params"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&in) != nil || len(in.Params) != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	p := in.Params[0]
	f.e.log.printf("%s %s %s", in.Method, p.URL, p.Data["name"]+p.Data["admin_server_cert"])
	answer := func(code int, msg string) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": in.ID, "result": []any{
			map[string]any{"url": p.URL, "status": map[string]any{"code": code, "message": "fake: " + msg}}}})
	}
	if r.Header.Get("Authorization") != "Bearer "+fmgToken || f.e.flt.on("login") {
		answer(-11, "token refused")
		return
	}
	if in.Method != "get" && f.e.flt.on("read-only") {
		answer(-11, "this user may not change anything")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if in.Method != "get" && f.e.flt.on("locked") {
		answer(-20055, "locked by somebody else")
		return
	}
	switch in.Method + " " + p.URL {
	case "add " + fmgCerts:
		name := p.Data["name"]
		if _, dup := f.certs[name]; dup || name == "" {
			answer(-2, "the name is missing or in use")
			return
		}
		certs, _ := splitPEM([]byte(p.Data["certificate"]))
		pair, err := tls.X509KeyPair([]byte(p.Data["certificate"]), []byte(p.Data["private-key"]))
		if err != nil || len(certs) != 1 || f.e.flt.on("import") {
			answer(-3, "not one certificate with its key")
			return
		}
		f.certs[name] = pair
		answer(0, "added")
	case "set " + fmgAdmin:
		if f.e.flt.on("lost") {
			cut(w)
			return
		}
		pair, ok := f.certs[p.Data["admin_server_cert"]]
		if !ok || f.e.flt.on("commit") {
			answer(-4, "no such certificate")
			return
		}
		if !bytes.Equal(f.inUse, pair.Certificate[0]) {
			f.inUse = pair.Certificate[0]
			f.e.web.serve(pair)
			if !f.e.flt.on("unsaved") {
				f.disk = &pair
			}
		}
		if f.e.flt.on("cut") {
			cut(w)
			return
		}
		if f.e.flt.on("cut-answer") {
			cutAfter(w, `{"id":`)
			return
		}
		answer(0, "set")
	default:
		answer(-5, "unknown method or path")
	}
}
