package fakedev

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The OpenManage Enterprise fake's fixed settings.
const (
	omeUser     = "admin"
	omePassword = "certpush-fake"
	omeActions  = "/api/ApplicationService/Actions/ApplicationService."
)

// Written from these public documents:
//   - https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/authentication?guid=guid-12bfee52-90ef-4ef0-b37c-f7071363fb11&lang=en-us
//   - https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/post-method-for-generatecsr?guid=guid-33a5e324-cdb3-4149-ab56-a184d5f72940&lang=en-us (the request's fields, a bare PEM answer)
//   - https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/post-method-for-uploadcertificate?guid=guid-04bd3344-ecc2-4d95-9884-386134aa82a7&lang=en-us (one certificate as the body)
//   - https://docs.ansible.com/projects/ansible/latest/collections/dellemc/openmanage/ome_application_certificate_module.html (the answer as JSON, four names at most, the same certificate again is taken, no access for some seconds after it)
//
// What they leave open, and what this fake does:
//   - Which fields a request needs: all of them, and only the email may be empty. A field has 64 characters at most, of letters, digits, spaces, full stops, commas and hyphens; the country has two letters, and a name has no wildcard.
//   - What becomes of the key of an earlier request: the newest request's key is the only one.
//   - Whether the key is kept after an upload: it is, until the next request.
//   - What a certificate needs: nothing but the newest request's key; with the fault picky also a subject, and a usage for signatures and key encipherment. Its names and dates aren't looked at.
//   - Which HTTP code goes with which refusal: 500 for a certificate that isn't for the newest request, 400 for everything else.
//   - When the web server restarts for a new certificate: once the upload is answered (HTTP 204) and Options.JobTime has passed, and before the answer with the fault import-cut.
func init() {
	register(Info{
		Name:     "ome",
		Variants: []string{"pem", "json"},
		Verified: true,
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"csr", "no signing request can be made (HTTP 400)"},
			{"csr-names", "the signing request has the first name only"},
			{"csr-error", "the signing request comes with an error beside it"},
			{"import", "the certificate is refused (HTTP 400)"},
			{"import-cut", "the web server restarts before it answers the upload"},
			{"import-lost", "the connection drops at the upload, and nothing changes"},
			{"others", "somebody else asks for a signing request before the upload"},
			{"csr-strange", "the signing request is answered with HTTP 200 and no request in it"},
			{"picky", "a certificate without a subject, or not for both signatures and key encipherment, is refused (HTTP 400)"},
		},
	}, func(e *Fake) (model, error) { return &openManage{e: e}, nil })
}

// What a field of a signing request may hold.
var (
	omeText    = regexp.MustCompile(`^[A-Za-z0-9 .,-]{1,64}$`)
	omeCountry = regexp.MustCompile(`^[A-Za-z]{2}$`)
)

type openManage struct {
	e *Fake

	mu   sync.Mutex
	key  *rsa.PrivateKey // of the newest signing request
	made int             // requests that took one of omeKeys
}

func (o *openManage) env(url string) []string {
	return []string{"CERTPUSH_OME_URL=" + url, "CERTPUSH_OME_USERNAME=" + omeUser, "CERTPUSH_OME_PASSWORD=" + omePassword,
		"CERTPUSH_OME_CA_FILE=" + o.e.trustFile, "CERTPUSH_OME_ALLOW_LEAF_ONLY=true",
		"CERTPUSH_OME_ORGANIZATION=Example Org", "CERTPUSH_OME_ORG_UNIT=Example Unit", "CERTPUSH_OME_CITY=Example City",
		"CERTPUSH_OME_STATE=Example State", "CERTPUSH_OME_COUNTRY=US"}
}

func omeFail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": "fake: " + msg}})
}

func (o *openManage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if u, p, ok := r.BasicAuth(); !ok || u != omeUser || p != omePassword || o.e.flt.on("login") {
		o.e.log.printf("login refused")
		omeFail(w, http.StatusUnauthorized, "login refused")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		omeFail(w, http.StatusBadRequest, "not a readable request")
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == omeActions+"GenerateCSR":
		o.e.log.printf("POST GenerateCSR")
		o.request(w, r.Header.Get("Content-Type"), body)
	case r.Method == http.MethodPost && r.URL.Path == omeActions+"UploadCertificate":
		o.e.log.printf("POST UploadCertificate")
		o.upload(w, r.Header.Get("Content-Type"), body)
	default:
		o.e.log.printf("unknown request")
		omeFail(w, http.StatusNotFound, "unknown path")
	}
}

// omeKeys are the keys for the first signing requests of every mocked
// appliance. Making one takes longer than the rest of a renewal.
var omeKeys = func() (all [6]func() (*rsa.PrivateKey, error)) {
	for i := range all {
		all[i] = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })
	}
	return all
}()

// newKey makes the key of the next request. No two requests of one appliance
// get the same.
func (o *openManage) newKey(size int) (*rsa.PrivateKey, error) {
	if size != 2048 || o.made == len(omeKeys) {
		return rsa.GenerateKey(rand.Reader, size)
	}
	o.made++
	return omeKeys[o.made-1]()
}

func (o *openManage) request(w http.ResponseWriter, kind string, body []byte) {
	var in struct {
		DistinguishedName, DepartmentName, BusinessName, Locality, State, Country, KeySize, San string

		Email *string
	}
	if kind != "application/json" || json.Unmarshal(body, &in) != nil {
		omeFail(w, http.StatusBadRequest, "not readable JSON")
		return
	}
	size := map[string]int{"2048": 2048, "4096": 4096}[in.KeySize]
	names := strings.Split(in.San, ",")
	bad := slices.ContainsFunc([]string{in.DepartmentName, in.BusinessName, in.Locality, in.State}, func(f string) bool { return !omeText.MatchString(f) })
	if bad || in.DistinguishedName == "" || !omeCountry.MatchString(in.Country) || in.Email == nil || in.San == "" ||
		size == 0 || len(names) > 4 || strings.Contains(in.DistinguishedName+in.San, "*") || o.e.flt.on("csr") {
		omeFail(w, http.StatusBadRequest, "a field is missing or can't be used")
		return
	}
	if o.e.flt.on("csr-names") {
		names = names[:1]
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: in.DistinguishedName, OrganizationalUnit: []string{in.DepartmentName},
		Organization: []string{in.BusinessName}, Locality: []string{in.Locality}, Province: []string{in.State}, Country: []string{in.Country}}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	if *in.Email != "" {
		tmpl.EmailAddresses = []string{*in.Email}
	}
	key, err := o.newKey(size)
	if err != nil {
		omeFail(w, http.StatusInternalServerError, "no key")
		return
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		omeFail(w, http.StatusBadRequest, "these names can't be used")
		return
	}
	o.key = key
	if o.e.flt.on("csr-strange") {
		_, _ = io.WriteString(w, "fake: try again later")
		return
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if o.e.opt.Variant == "pem" && !o.e.flt.on("csr-error") {
		_, _ = w.Write(csr)
		return
	}
	out := map[string]any{"CertificateData": string(csr)}
	if o.e.flt.on("csr-error") {
		out["error"] = map[string]string{"message": "fake: something went wrong"}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (o *openManage) upload(w http.ResponseWriter, kind string, body []byte) {
	if o.e.flt.on("import-lost") {
		cut(w)
		return
	}
	if o.e.flt.on("others") {
		if key, err := o.newKey(2048); err == nil {
			o.key = key
		}
	}
	certs, rest := splitPEM(body)
	if kind != "application/octet-stream" || len(certs) != 1 || len(rest) != 0 || o.e.flt.on("import") {
		omeFail(w, http.StatusBadRequest, "not one certificate")
		return
	}
	leaf, err := x509.ParseCertificate(certs[0].Bytes)
	const usage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	if err != nil || o.e.flt.on("picky") && (len(leaf.Subject.Names) == 0 || leaf.KeyUsage&usage != usage) {
		omeFail(w, http.StatusBadRequest, "not a certificate for a web server")
		return
	}
	if o.key == nil || !o.key.PublicKey.Equal(leaf.PublicKey) {
		omeFail(w, http.StatusInternalServerError, "not for the newest signing request")
		return
	}
	next := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: o.key}
	if o.e.flt.on("import-cut") {
		o.e.web.serve(next)
		cut(w)
		return
	}
	o.e.later.after(o.e.opt.JobTime, func() { o.e.web.serve(next) })
	w.WriteHeader(http.StatusNoContent)
}
