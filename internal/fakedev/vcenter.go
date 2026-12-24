package fakedev

import (
	"bytes"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"sync"
)

// The vCenter fake's fixed settings.
const (
	vcUser     = "administrator@vsphere.local"
	vcPassword = "certpush-fake"
	vcTLS      = "/api/vcenter/certificate-management/vcenter/tls"
)

// Written from these public documents:
//   - https://developer.broadcom.com/xapis/vsphere-automation-api/8.0.3/vcenter/certificate_management-vcenter/tls/ (the call and its fields)
//   - https://docs.vmware.com/en/VMware-vSphere/8.0/vsphere-automation-rest-programming-guide/GUID-032BC302-EBA7-4407-ABBB-41E76FBBE250.html (replacing the certificate)
//   - https://knowledge.broadcom.com/external/article/392844 (an HTTP 500 although the certificate was replaced)
//
// What they leave open:
//   - The words of errors: all are this fake's own, apart from the service name APPLMGMT, which tells the case in article 392844 apart.
//   - Whether root_cert may stop at an intermediate: here it may, when it signed the certificate.
//   - Whether the intermediates are served: here they are.
//   - When the services restart: here right after the answer.
func init() {
	register(Info{
		Name: "vcenter",
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"expired", "the session has ended by the time the certificate arrives (HTTP 401)"},
			{"import", "the certificate is refused"},
			{"notify", "the certificate is replaced, but the answer is HTTP 500 about a service that wasn't told"},
			{"cut", "the certificate is replaced, but the connection drops before the answer"},
			{"lost", "the connection drops and nothing is replaced"},
		},
	}, func(e *Fake) (model, error) { return &vCenter{e: e, sessions: map[string]bool{}}, nil })
}

type vCenter struct {
	e *Fake

	mu       sync.Mutex
	sessions map[string]bool
	leaf     []byte // the installed certificate
}

func (v *vCenter) env(url string) []string {
	return []string{"CERTPUSH_VCENTER_URL=" + url, "CERTPUSH_VCENTER_USERNAME=" + vcUser,
		"CERTPUSH_VCENTER_PASSWORD=" + vcPassword, "CERTPUSH_VCENTER_INSECURE=true"}
}

func vcFail(w http.ResponseWriter, status int, typ, msg string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error_type": typ, "messages": []map[string]any{{"default_message": msg}}})
}

func (v *vCenter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	v.e.log.printf("%s %s", r.Method, r.URL.Path)
	v.mu.Lock()
	defer v.mu.Unlock()
	if r.URL.Path == "/api/session" && r.Method == http.MethodPost {
		user, pass, _ := r.BasicAuth()
		if user != vcUser || pass != vcPassword || v.e.flt.on("login") {
			vcFail(w, http.StatusUnauthorized, "UNAUTHENTICATED", "fake: login refused")
			return
		}
		id := uuid()
		v.sessions[id] = true
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(id)
		return
	}
	id := r.Header.Get("vmware-api-session-id")
	if !v.sessions[id] || (r.Method == http.MethodPut && v.e.flt.on("expired")) {
		vcFail(w, http.StatusUnauthorized, "UNAUTHENTICATED", "fake: no such session")
		return
	}
	switch {
	case r.URL.Path == "/api/session" && r.Method == http.MethodDelete:
		delete(v.sessions, id)
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == vcTLS && r.Method == http.MethodPut:
		v.replace(w, r)
	default:
		vcFail(w, http.StatusNotFound, "NOT_FOUND", "fake: unknown path")
	}
}

func (v *vCenter) replace(w http.ResponseWriter, r *http.Request) {
	bad := func(msg string) { vcFail(w, http.StatusBadRequest, "INVALID_ARGUMENT", msg) }
	var b struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
		Root string `json:"root_cert"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&b) != nil {
		bad("fake: not readable JSON")
		return
	}
	if v.e.flt.on("lost") {
		cut(w)
		return
	}
	if v.e.flt.on("import") {
		bad("fake: refused by the import fault")
		return
	}
	certs, _ := splitPEM([]byte(b.Cert))
	if len(certs) != 1 {
		bad("fake: cert must be one certificate")
		return
	}
	roots, _ := splitPEM([]byte(b.Root))
	pair, err := tls.X509KeyPair(append(pem.EncodeToMemory(certs[0]), encodePEM(roots)...), []byte(b.Key))
	if err != nil {
		bad("fake: the key belongs to another certificate, or one of them isn't readable")
		return
	}
	if k, ok := pair.PrivateKey.(*rsa.PrivateKey); !ok || k.N.BitLen() < 2048 {
		bad("fake: only RSA keys of 2048 bits or more")
		return
	}
	leaf, _ := x509.ParseCertificate(certs[0].Bytes)
	signed := false
	for _, c := range roots {
		if ca, err := x509.ParseCertificate(c.Bytes); err == nil && leaf.CheckSignatureFrom(ca) == nil {
			signed = true
		}
	}
	if !signed {
		bad("fake: the issuer isn't trusted and root_cert doesn't have it")
		return
	}
	if !bytes.Equal(v.leaf, leaf.Raw) {
		v.leaf = leaf.Raw
		clear(v.sessions) // the services restart
		v.e.web.serve(pair)
	}
	switch {
	case v.e.flt.on("notify"):
		vcFail(w, http.StatusInternalServerError, "ERROR", "fake: could not tell APPLMGMT")
	case v.e.flt.on("cut"):
		cut(w)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
