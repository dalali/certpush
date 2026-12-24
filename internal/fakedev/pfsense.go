package fakedev

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const pfKey = "certpush-fake-key"

// Written from these public documents:
//   - https://github.com/pfrest/pfSense-pkg-RESTAPI (the documentation of the REST API package, Apache-2.0)
//   - https://docs.netgate.com/pfsense/en/latest/certificates/certificate.html
//
// The words of every message are this fake's own. certpush also runs against
// real pfSense CE every day; this fake is for the failures that can't be
// asked of it.
//
// What the documents leave open:
//   - Whether the web server restarts before or after the answer: after it, or before with the fault commit-cut.
//   - Whether changing a certificate in use is served at once: here only once the web GUI's settings are sent.
func init() {
	register(Info{
		Name: "pfsense",
		Faults: []Fault{
			{"login", "the API key is refused (HTTP 401)"},
			{"no-package", "the REST API package isn't installed (HTTP 404)"},
			{"import", "the certificate is refused (HTTP 400)"},
			{"commit", "the web GUI's settings can't be changed (HTTP 500)"},
			{"commit-cut", "the web GUI takes the certificate, but restarts before it answers"},
			{"cut-short", "the connection drops while the web GUI's settings are sent, which changes nothing"},
		},
	}, newPfSense)
}

type pfCert struct {
	ID    int    `json:"id"`
	RefID string `json:"refid"`
	Descr string `json:"descr"`
	pair  tls.Certificate
}

type pfSense struct {
	e *Fake

	mu    sync.Mutex
	certs []*pfCert
}

func newPfSense(e *Fake) (model, error) {
	first, err := factoryCert("pfsense-first")
	return &pfSense{e: e, certs: []*pfCert{{RefID: "fake0", Descr: "theirs", pair: first}}}, err
}

func (p *pfSense) env(url string) []string {
	return []string{"CERTPUSH_PFSENSE_URL=" + url, "CERTPUSH_PFSENSE_API_KEY=" + pfKey, "CERTPUSH_PFSENSE_INSECURE=true"}
}

func (p *pfSense) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	p.e.log.printf("%s %s", r.Method, r.URL.Path)
	answer := func(status int, message string, data any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": status, "message": message, "data": data})
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v2/system/")
	if !ok || p.e.flt.on("no-package") {
		answer(http.StatusNotFound, "fake: unknown path", nil)
		return
	}
	if r.Header.Get("X-API-Key") != pfKey || p.e.flt.on("login") {
		answer(http.StatusUnauthorized, "fake: key refused", nil)
		return
	}
	body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var in struct {
		ID         *int
		Descr      string
		Crt, Prv   string
		SSLCertRef string
	}
	if len(body) > 0 && json.Unmarshal(body, &in) != nil {
		answer(http.StatusBadRequest, "fake: not readable JSON", nil)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch what := r.Method + " " + path; what {
	case "GET certificates":
		answer(http.StatusOK, "", p.certs)
	case "POST certificate", "PATCH certificate":
		var c *pfCert
		if what == "POST certificate" {
			c = &pfCert{ID: len(p.certs), RefID: fmt.Sprintf("fake%d", len(p.certs))}
		} else if in.ID == nil || *in.ID < 0 || *in.ID >= len(p.certs) {
			answer(http.StatusNotFound, "fake: no such certificate", nil)
			return
		} else {
			c = p.certs[*in.ID]
		}
		pair, err := tls.X509KeyPair([]byte(in.Crt), []byte(in.Prv))
		if err != nil || in.Descr == "" || p.e.flt.on("import") {
			answer(http.StatusBadRequest, "fake: needs a description and a certificate with its key", nil)
			return
		}
		c.Descr, c.pair = in.Descr, pair
		if c.ID == len(p.certs) {
			p.certs = append(p.certs, c)
		}
		answer(http.StatusOK, "", c)
	case "PATCH webgui/settings":
		if p.e.flt.on("cut-short") {
			cut(w)
			return
		}
		for _, c := range p.certs {
			if c.RefID == in.SSLCertRef && !p.e.flt.on("commit") {
				if p.e.flt.on("commit-cut") {
					cut(w)
				} else {
					answer(http.StatusOK, "", map[string]string{"sslcertref": c.RefID})
				}
				time.AfterFunc(p.e.opt.JobTime, func() { p.e.web.serve(c.pair) })
				return
			}
		}
		answer(http.StatusInternalServerError, "fake: can't use this certificate", nil)
	default:
		answer(http.StatusNotFound, "fake: unknown path", nil)
	}
}
