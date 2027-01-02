package fakedev

import (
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
	"sort"
	"strings"
	"sync"
)

// The FortiGate fake's fixed settings.
const (
	fgtToken   = "certpush-fake-token"
	fgtImport  = "/api/v2/monitor/vpn-certificate/local/import"
	fgtCA      = "/api/v2/monitor/vpn-certificate/ca/import"
	fgtLocal   = "/api/v2/cmdb/vpn.certificate/local"
	fgtFactory = "factory"
)

// Written from these public documents:
//   - https://docs.fortinet.com/document/fortigate/7.2.13/administration-guide/379103 (importing a certificate through the API)
//   - https://docs.fortinet.com/document/fortigate/7.2.7/administration-guide/907098 (the same settings in the CLI)
//   - https://community.fortinet.com/fortigate-3/technical-tip-uploading-a-certificate-using-an-api-134662
//   - https://fortigate-api.readthedocs.io/en/stable/rest_api/6.4.14/cmdb/certificate.html (open-source client: reading and deleting certificates)
//   - https://github.com/acmesh-official/acme.sh/wiki/deployhooks (its FortiGate hook, for error -328 and that intermediates go in the CA store; behaviour only, no code)
//
// What they leave open:
//   - Error numbers: -328 for a certificate that is already there is the only one certpush reads; every other failure here is -1.
//   - Whether the web server restarts when its certificate changes, and whether the answer still arrives: here it restarts after answering; the fault cut drops the answer.
//   - Whether a failure comes with an HTTP error or only in the body: here with HTTP 500; the fault body puts it in the body alone.
//   - How many certificates there is room for: here no limit; with the fault full, five.
//   - When a change is on the disk: at once, or too late for a power cut (the fault unsaved).
func init() {
	register(Info{
		Name:     "fortigate",
		Variants: []string{"admin", "sslvpn"},
		Faults: []Fault{
			{"login", "the API token is refused (HTTP 401)"},
			{"import", "the certificate is refused"},
			{"body", "the certificate is refused, with HTTP 200 and the failure in the body"},
			{"read-only", "the token's profile may look at everything and change nothing (HTTP 403)"},
			{"full", "with five certificates in the store every import is refused until one is deleted"},
			{"unsaved", "a restart brings back the certificates and the settings from before the changes"},
			{"intermediate", "CA certificates are refused"},
			{"commit", "the admin interface's certificate can't be changed"},
			{"sslvpn", "SSL VPN's certificate can't be changed"},
			{"cut", "the admin interface's certificate changes, but the connection drops before the answer"},
			{"lost", "the connection drops and nothing changes"},
		},
	}, newFortiGate)
}

type fortiGate struct {
	e   *Fake
	vpn *webServer // the SSL VPN listener

	mu           sync.Mutex
	certs        map[string]tls.Certificate
	cas          map[string]*x509.Certificate
	admin, vpnIn string // names in use
	disk         fgtDisk
}

// fgtDisk is what a restart brings back: the stores and the names in use.
type fgtDisk struct {
	certs        map[string]tls.Certificate
	cas          map[string]*x509.Certificate
	admin, vpnIn string
}

// reboot uses what the disk has.
func (f *fortiGate) reboot() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.certs, f.cas = maps.Clone(f.disk.certs), maps.Clone(f.disk.cas)
	f.admin, f.vpnIn = f.disk.admin, f.disk.vpnIn
	if f.admin == fgtFactory {
		f.e.web.swap(f.e.own)
	} else {
		f.e.web.swap(withIssuers(f.certs[f.admin], f.cas))
	}
	f.vpn.swap(withIssuers(f.certs[f.vpnIn], f.cas))
}

// save puts everything on the disk, unless the fault unsaved is on. Each
// change does, so the names in use are always in the store that a restart
// brings back with them.
func (f *fortiGate) save() {
	if !f.e.flt.on("unsaved") {
		f.snapshot()
	}
}

func (f *fortiGate) snapshot() {
	f.disk = fgtDisk{maps.Clone(f.certs), maps.Clone(f.cas), f.admin, f.vpnIn}
}

func newFortiGate(e *Fake) (model, error) {
	first, err := factoryCert("fortigate-ssl-vpn")
	if err != nil {
		return nil, err
	}
	f := &fortiGate{e: e, certs: map[string]tls.Certificate{fgtFactory: first}, cas: map[string]*x509.Certificate{}, admin: fgtFactory, vpnIn: fgtFactory}
	f.snapshot() // it comes with this on the disk, whatever the faults are
	f.vpn, err = e.listen(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "certpush FortiGate fake: SSL VPN")
	}), first)
	return f, err
}

func (f *fortiGate) env(url string) []string {
	return []string{"CERTPUSH_FORTIGATE_URL=" + url, "CERTPUSH_FORTIGATE_TOKEN=" + fgtToken, "CERTPUSH_FORTIGATE_INSECURE=true",
		fmt.Sprintf("CERTPUSH_FORTIGATE_SSLVPN=%v", f.e.opt.Variant == "sslvpn")}
}

func (f *fortiGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	f.e.log.printf("%s %s", r.Method, r.URL.Path)
	if r.Header.Get("Authorization") != "Bearer "+fgtToken || f.e.flt.on("login") {
		// Read the body first: answering before it is read can close the
		// connection while the client is still writing it.
		_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 1<<20))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	fail := func(code int) {
		if !f.e.flt.on("body") {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "http_status": 500, "error": code})
	}
	ok := func(results any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "http_status": 200, "results": results})
	}
	if r.Method != http.MethodGet && f.e.flt.on("read-only") {
		_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 1<<20))
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var in map[string]string
	if data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20)); len(data) > 0 && json.Unmarshal(data, &in) != nil {
		fail(-1)
		return
	}
	file, _ := base64.StdEncoding.DecodeString(in["file_content"])
	f.mu.Lock()
	defer f.mu.Unlock()
	switch op := r.Method + " " + r.URL.Path; {
	case op == "POST "+fgtImport:
		key, _ := base64.StdEncoding.DecodeString(in["key_file_content"])
		pair, err := tls.X509KeyPair(file, key)
		name := in["certname"]
		_, dup := f.certs[name]
		if f.e.flt.on("full") && len(f.certs) >= 6 { // and the factory's
			fail(-4)
			return
		}
		if err != nil || dup || name == "" || len(name) > 35 || in["type"] != "regular" || in["scope"] != "global" || f.e.flt.on("import") || f.e.flt.on("body") {
			fail(-1)
			return
		}
		pair.Certificate = pair.Certificate[:1] // the chain comes from the CA store
		f.certs[name] = pair
		f.save()
		ok(nil)
	case op == "POST "+fgtCA:
		b, _ := pem.Decode(file)
		if b == nil || in["import_method"] != "file" || in["scope"] != "global" || f.e.flt.on("intermediate") {
			fail(-1)
			return
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			fail(-1)
			return
		}
		if _, have := f.cas[string(c.Raw)]; have {
			fail(-328)
			return
		}
		f.cas[string(c.Raw)] = c
		f.save()
		ok(nil)
	case op == "PUT /api/v2/cmdb/system/global":
		name := in["admin-server-cert"]
		c, have := f.certs[name]
		if f.e.flt.on("lost") {
			cut(w)
			return
		}
		if !have || f.e.flt.on("commit") {
			fail(-1)
			return
		}
		if f.admin != name {
			f.admin = name
			f.e.web.serve(withIssuers(c, f.cas))
			f.save()
		}
		if f.e.flt.on("cut") {
			cut(w)
			return
		}
		ok(nil)
	case op == "PUT /api/v2/cmdb/vpn.ssl/settings":
		name := in["servercert"]
		c, have := f.certs[name]
		if !have || f.e.flt.on("sslvpn") {
			fail(-1)
			return
		}
		f.vpnIn = name
		f.vpn.swap(withIssuers(c, f.cas))
		f.save()
		ok(nil)
	case op == "GET "+fgtLocal:
		var names []string
		for n := range f.certs {
			names = append(names, n)
		}
		sort.Strings(names)
		list := []map[string]string{}
		for _, n := range names {
			list = append(list, map[string]string{"name": n})
		}
		ok(list)
	case strings.HasPrefix(op, "DELETE "+fgtLocal+"/"):
		name := path.Base(r.URL.Path)
		if _, have := f.certs[name]; !have || name == f.admin || name == f.vpnIn {
			fail(-1)
			return
		}
		delete(f.certs, name)
		f.save()
		ok(nil)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
