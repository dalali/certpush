package fakedev

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// The OpenManage Enterprise fake's fixed login.
const (
	omeUser     = "admin"
	omePassword = "certpush-fake"
	omeActions  = "/api/ApplicationService/Actions/ApplicationService."
)

// Written from these pages of Dell's public OpenManage Enterprise 3.10 API guide:
//   - https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/authentication?guid=guid-12bfee52-90ef-4ef0-b37c-f7071363fb11&lang=en-us
//   - https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/post-method-for-generatecsr?guid=guid-33a5e324-cdb3-4149-ab56-a184d5f72940&lang=en-us
//   - https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/post-method-for-uploadcertificate?guid=guid-04bd3344-ecc2-4d95-9884-386134aa82a7&lang=en-us
//
// What they leave open:
//   - What a refused upload answers: here HTTP 400 with this fake's own words.
//   - When the web server restarts: here right after the answer, or, with the fault import-cut, before it.
func init() {
	register(Info{
		Name:     "ome",
		Verified: true,
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"csr", "no signing request can be made (HTTP 500)"},
			{"import", "the certificate is refused (HTTP 400)"},
			{"import-cut", "the certificate is taken, but the web server restarts before it answers"},
			{"cut-short", "the connection drops during the upload, which changes nothing"},
		},
	}, func(e *Fake) (model, error) { return &ome{e: e}, nil })
}

type ome struct {
	e *Fake

	mu  sync.Mutex
	key *rsa.PrivateKey // of the last signing request
}

func (o *ome) env(url string) []string {
	return []string{"CERTPUSH_OME_URL=" + url, "CERTPUSH_OME_USERNAME=" + omeUser, "CERTPUSH_OME_PASSWORD=" + omePassword,
		"CERTPUSH_OME_CA_FILE=" + o.e.trustFile, "CERTPUSH_OME_ALLOW_LEAF_ONLY=true"}
}

func (o *ome) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.e.log.printf("%s %s", r.Method, r.URL.Path)
	fail := func(status int, why string) { http.Error(w, "fake: "+why, status) }
	if user, pass, _ := r.BasicAuth(); user != omeUser || pass != omePassword || o.e.flt.on("login") {
		fail(http.StatusUnauthorized, "login refused")
		return
	}
	data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	o.mu.Lock()
	defer o.mu.Unlock()
	switch r.Method + " " + r.URL.Path {
	case "POST " + omeActions + "GenerateCSR":
		var in struct{ DistinguishedName, DepartmentName, BusinessName, Locality, State, Country, KeySize, San string }
		bits := 0
		if json.Unmarshal(data, &in) == nil {
			bits, _ = strconv.Atoi(in.KeySize)
		}
		if in.DistinguishedName == "" || (bits != 2048 && bits != 4096) || strings.Count(in.San, ",") > 3 {
			fail(http.StatusBadRequest, "needs a name, 2048 or 4096 bits and at most four alternative names")
			return
		}
		if o.e.flt.on("csr") {
			fail(http.StatusInternalServerError, "no signing request")
			return
		}
		one := func(s string) []string {
			if s == "" {
				return nil
			}
			return []string{s}
		}
		key, req, err := signingRequest(pkix.Name{CommonName: in.DistinguishedName, OrganizationalUnit: one(in.DepartmentName),
			Organization: one(in.BusinessName), Locality: one(in.Locality), Province: one(in.State), Country: one(in.Country)}, in.San, bits)
		if err != nil {
			fail(http.StatusBadRequest, "these names can't be used")
			return
		}
		o.key = key
		_, _ = w.Write(req)
	case "POST " + omeActions + "UploadCertificate":
		if o.e.flt.on("cut-short") {
			cut(w)
			return
		}
		certs, rest := splitPEM(data)
		if len(certs) != 1 || len(rest) != 0 || r.Header.Get("Content-Type") != "application/octet-stream" {
			fail(http.StatusBadRequest, "needs one certificate as an octet stream")
			return
		}
		leaf, err := x509.ParseCertificate(certs[0].Bytes)
		if err != nil || o.key == nil || !o.key.PublicKey.Equal(leaf.PublicKey) || o.e.flt.on("import") {
			fail(http.StatusBadRequest, "not a certificate for the last signing request")
			return
		}
		o.e.web.serve(tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: o.key})
		if o.e.flt.on("import-cut") {
			cut(w)
		}
	default:
		fail(http.StatusNotFound, "unknown path")
	}
}
