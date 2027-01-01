package fakedev

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
)

// Written from these public documents:
//   - https://www.arubanetworks.com/techdocs/AOS-CX/10.10/PDF/security_8360.pdf (certificate entries, the terminal import, the applications table)
//   - https://www.arubanetworks.com/techdocs/AOS-CX/10.09/PDF/security_8360.pdf (taking an application back to its default)
//   - https://www.arubanetworks.com/techdocs/AOS-CX/10.10/PDF/cli_4100i.pdf (write memory)
//
// The text it answers is this fake's own, apart from the phrases the
// provider looks for: a question that ends in "ctrl-D:", a line that ends
// in the profile and "imported successfully", the rows of the applications table and "Success".
//
// What the documents leave open:
//   - Whether the web server restarts for a new certificate: here it does in the variant restart only.
//   - What the switch says when it refuses something.
//
// The trust anchor profile only has to have the right name: the fake doesn't
// check who issued the certificate.
func init() {
	register(Info{
		Name:     "arubacx",
		Variants: []string{"swap", "restart"},
		Faults: []Fault{
			{"login", "the SSH login is refused"},
			{"import", "the certificate is refused"},
			{"commit", "the new certificate is bound, but is not valid"},
			{"not-served", "the new certificate is bound, but the web server keeps the old one"},
			{"save", "the configuration can't be saved"},
			{"drop-import", "the connection drops in the middle of the import"},
			{"drop-bind", "the connection drops right after the certificate is bound"},
		},
	}, newArubaCX)
}

const cxProfile = "fake-root"

type arubaCX struct {
	e       *Fake
	ssh     string
	known   string
	factory tls.Certificate

	mu      sync.Mutex
	entries map[string]*tls.Certificate // nil until a certificate is imported
	bound   string                      // "" for the switch's own
	saved   string
}

func newArubaCX(e *Fake) (model, error) {
	x := &arubaCX{e: e, entries: map[string]*tls.Certificate{}}
	var err error
	if x.factory, err = factoryCert("arubacx-first"); err != nil {
		return nil, err
	}
	if x.ssh, err = e.serveShell(func() shell { return &cxShell{x: x} }); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp("", "certpush-fake-known-hosts-")
	if err != nil {
		return nil, err
	}
	x.known = f.Name()
	e.closers = append(e.closers, func() error { return os.Remove(x.known) })
	host, port, _ := strings.Cut(x.ssh, ":")
	_, key, _ := strings.Cut(e.hostKey, " ")
	fmt.Fprintf(f, "[%s]:%s %s", host, port, key)
	return x, f.Close()
}

func (x *arubaCX) env(string) []string {
	return []string{"CERTPUSH_ARUBACX_HOST=" + x.ssh, "CERTPUSH_ARUBACX_USER=" + sshUser, "CERTPUSH_ARUBACX_PASSWORD=" + sshPassword,
		"CERTPUSH_ARUBACX_KNOWN_HOSTS=" + x.known, "CERTPUSH_ARUBACX_TA_PROFILE=" + cxProfile, "CERTPUSH_ARUBACX_HTTPS_ADDR=" + x.e.web.addr}
}

func (x *arubaCX) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	fmt.Fprintln(w, "certpush AOS-CX fake: the https-server application")
}

func (x *arubaCX) bind(name string) {
	x.bound = name
	c := x.factory
	if name != "" {
		c = *x.entries[name]
	}
	switch {
	case x.e.flt.on("not-served"):
	case x.e.opt.Variant == "restart":
		x.e.web.serve(c)
	default:
		x.e.web.swap(c)
	}
}

type cxShell struct {
	x     *arubaCX
	mode  string // "", config, or paste
	entry string // the certificate entry being edited
	paste []string
}

func (s *cxShell) prompt() string {
	switch {
	case s.mode == "paste":
		return ""
	case s.entry != "":
		return "fake(config-cert-" + s.entry + ")# "
	case s.mode == "config":
		return "fake(config)# "
	}
	return "fake# "
}

func (s *cxShell) refuse() string {
	if s.mode == "paste" {
		s.mode = "config"
	}
	return "fake: refused"
}

func (s *cxShell) line(l string) (string, error) {
	x := s.x
	x.mu.Lock()
	defer x.mu.Unlock()
	if s.mode == "paste" {
		if l != endOfInput {
			s.paste = append(s.paste, l)
			if x.e.flt.on("drop-import") {
				return "", errDrop
			}
			return "", nil
		}
		s.mode = "config"
		bundle := []byte(strings.Join(s.paste, "\n"))
		pair, err := tls.X509KeyPair(bundle, bundle)
		switch {
		case err != nil:
			return "fake: not a certificate with its key", nil
		case x.e.flt.on("import"):
			return "fake: refused by the import fault", nil
		}
		x.entries[s.entry] = &pair
		return "fake: checked with " + cxProfile + " and imported successfully", nil
	}
	x.e.log.printf("%s", l)
	f := strings.Fields(l)
	config := s.mode == "config" && s.entry == ""
	const pki = "crypto pki certificate "
	const app = "crypto pki application https-server certificate"
	switch {
	case l == "no page" || l == "":
		return "", nil
	case l == "show crypto pki application":
		status := "valid"
		if x.e.flt.on("commit") && x.bound != x.saved {
			status = "fake-invalid"
		}
		if x.bound == "" {
			return "https-server not configured, using local-cert", nil
		}
		return "https-server " + x.bound + " " + status, nil
	case l == "configure terminal" && s.mode == "":
		s.mode = "config"
		return "", nil
	case l == "end":
		s.mode, s.entry = "", ""
		return "", nil
	case l == "exit" && s.entry != "":
		s.entry = ""
		return "", nil
	case l == "write memory" && s.mode == "":
		if x.e.flt.on("save") {
			return "fake: not saved", nil
		}
		x.saved = x.bound
		return "Success", nil
	case config && strings.HasPrefix(l, pki) && len(f) == 4:
		s.entry = f[3]
		if _, have := x.entries[s.entry]; !have {
			x.entries[s.entry] = nil
		}
		return "", nil
	case s.entry != "" && l == "import terminal ta-profile "+cxProfile:
		s.mode, s.paste = "paste", nil
		return "fake: paste it, then ctrl-D:", nil
	case config && l == "no "+app:
		x.bind("")
		return "", nil
	case config && strings.HasPrefix(l, app+" ") && len(f) == 6:
		if x.entries[f[5]] == nil {
			return "fake: nothing imported under that name", nil
		}
		x.bind(f[5])
		if x.e.flt.on("drop-bind") {
			return "", errDrop
		}
		return "", nil
	case config && strings.HasPrefix(l, "no "+pki) && len(f) == 5:
		if _, have := x.entries[f[4]]; !have || f[4] == x.bound {
			return "fake: not there, or in use", nil
		}
		delete(x.entries, f[4])
		return "", nil
	}
	return "fake: unknown command", nil
}
