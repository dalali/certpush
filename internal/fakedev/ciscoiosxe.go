package fakedev

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
)

// Written from these public documents:
//   - https://www.cisco.com/c/en/us/support/docs/security-vpn/public-key-infrastructure-pki/220422-configure-ca-signed-certificates-with-io.html (the PKCS #12 import and its question about existing keys)
//   - https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/223258-install-web-admin-certificates-on.html (the HTTPS server's trustpoint, its restart and its status)
//   - https://www3-realm.cisco.com/en/US/docs/ios-xml/ios/security/a1/sec-cr-c4.html (crypto key zeroize)
//
// The text it answers is this fake's own, apart from the phrases the
// provider looks for: "quit" on a line by itself, [yes/no], "[OK]", "HTTP
// secure server status:", "HTTP secure server trustpoint:", "Certificate",
// "Key name:" and a leading "% Error".
//
// What the documents leave open:
//   - What the HTTPS server serves between a new trustpoint and its restart: here the old certificate.
//   - The type name of an ECDSA key pair: "ec", as the command reference has it for zeroize.
func init() {
	register(Info{
		Name:     "ciscoiosxe",
		Variants: []string{"privileged", "enable"},
		Faults: []Fault{
			{"login", "the SSH login is refused"},
			{"import", "the PKCS #12 import is refused"},
			{"commit", "the HTTPS server can't be given the trustpoint"},
			{"save", "the configuration can't be saved"},
			{"drop-import", "the connection drops in the middle of the import"},
			{"drop-bind", "the connection drops after the HTTPS server got the trustpoint, before its restart"},
			{"drop-restart", "the connection drops while the HTTPS server is off"},
			{"drop-restart-locked", "the connection drops while the HTTPS server is off, and SSH logins are refused from then on"},
		},
	}, newIOSXE)
}

type iosXE struct {
	ciscoState
	ssh     string
	point   string // the HTTPS server's trustpoint
	enabled bool
}

func newIOSXE(e *Fake) (model, error) {
	first, err := factoryCert("ciscoiosxe-first")
	if err != nil {
		return nil, err
	}
	x := &iosXE{ciscoState: ciscoState{e: e, points: map[string]*tls.Certificate{"theirs": &first}, keys: map[string]string{"theirs": "rsa"}},
		point: "theirs", enabled: true}
	x.ssh, err = e.serveShell(func() shell {
		s := &iosShell{x: x, mode: "exec"}
		if e.opt.Variant == "enable" {
			s.mode = "user"
		}
		return s
	})
	return x, err
}

func (x *iosXE) env(string) []string {
	env := []string{"CERTPUSH_CISCOIOSXE_HOST=" + x.ssh, "CERTPUSH_CISCOIOSXE_USER=" + ciscoUser, "CERTPUSH_CISCOIOSXE_PASSWORD=" + ciscoPassword,
		"CERTPUSH_CISCOIOSXE_INSECURE_HOST_KEY=true", "CERTPUSH_CISCOIOSXE_HTTPS_ADDR=" + x.e.web.addr}
	if x.e.opt.Variant == "enable" {
		env = append(env, "CERTPUSH_CISCOIOSXE_ENABLE_PASSWORD="+ciscoEnable)
	}
	return env
}

func (x *iosXE) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	fmt.Fprintln(w, "certpush Cisco IOS XE fake: the HTTPS server")
}

type iosShell struct {
	x          *iosXE
	mode       string // user, enable, exec, config, paste, question
	name, pass string
	paste      []string
	yes        func() string // what a yes to the open question does
}

func (s *iosShell) prompt() string {
	switch s.mode {
	case "user":
		return "fake>"
	case "enable":
		return "Password: "
	case "config":
		return "fake(config)#"
	case "question":
		return "fake: go ahead? [yes/no]: "
	case "paste":
		return ""
	}
	return "fake#"
}

func (s *iosShell) line(l string) (string, error) {
	x := s.x
	x.mu.Lock()
	defer x.mu.Unlock()
	take := func() string {
		if why := x.importPKCS12(s.name, s.pass, s.paste, "ec"); why != "" {
			return "% Error: fake: " + why
		}
		return "fake: imported"
	}
	switch s.mode {
	case "paste":
		if l != "quit" && l != "" {
			s.paste = append(s.paste, l)
			if x.e.flt.on("drop-import") {
				return "", errDrop
			}
			return "", nil
		}
		if _, have := x.keys[s.name]; have {
			s.mode, s.yes = "question", take
			return "", nil
		}
		s.mode = "config"
		return take(), nil
	case "question":
		s.mode = "config"
		if l != "yes" {
			return "% Error: fake: not done", nil
		}
		return s.yes(), nil
	case "enable":
		s.mode = "user"
		if l == ciscoEnable {
			s.mode = "exec"
		}
		return "", nil
	case "user":
		if l == "enable" {
			s.mode = "enable"
			return "", nil
		}
		return "% Error: fake: enable first", nil
	}
	x.e.log.printf("%s", redactPKCS12(l))
	f := strings.Fields(l)
	config := s.mode == "config"
	switch {
	case l == "terminal length 0":
		return "", nil
	case l == "show ip http server secure status":
		st := "Disabled"
		if x.enabled {
			st = "Enabled"
		}
		return "HTTP secure server status: " + st + "\nHTTP secure server trustpoint: " + x.point, nil
	case l == "show running-config":
		return x.config(), nil
	case strings.HasPrefix(l, "show crypto pki certificates ") && len(f) == 5:
		return x.showCert(f[4]), nil
	case strings.HasPrefix(l, "show crypto key mypubkey ") && len(f) == 5:
		return x.showKeys(f[4]), nil
	case l == "write memory":
		if x.e.flt.on("save") {
			return "fake: not saved", nil
		}
		x.saves++
		return "[OK]", nil
	case l == "configure terminal":
		s.mode = "config"
		return "", nil
	case l == "end":
		s.mode = "exec"
		return "", nil
	case config && len(f) == 8 && strings.HasPrefix(l, "crypto pki import ") && f[4] == "pkcs12" && f[5] == "terminal" && f[6] == "password":
		s.mode, s.name, s.pass, s.paste = "paste", f[3], f[7], nil
		return "fake: paste it, then \"quit\" on a line by itself:", nil
	case config && len(f) == 4 && strings.HasPrefix(l, "ip http secure-trustpoint "):
		if x.points[f[3]] == nil || x.e.flt.on("commit") {
			return "% Error: fake: can't use " + f[3], nil
		}
		x.point = f[3]
		if x.e.flt.on("drop-bind") {
			return "", errDrop
		}
		return "", nil
	case config && l == "no ip http secure-server":
		x.enabled = false
		if x.e.flt.on("drop-restart") {
			return "", errDrop
		}
		if x.e.flt.on("drop-restart-locked") {
			_ = x.e.SetFaults("login")
			return "", errDrop
		}
		return "", nil
	case config && l == "ip http secure-server":
		if c := x.points[x.point]; !x.enabled && c != nil {
			x.e.web.serve(*c)
		}
		x.enabled = true
		return "", nil
	case config && len(f) == 5 && strings.HasPrefix(l, "no crypto pki trustpoint "):
		s.mode, s.yes = "question", func() string { delete(x.points, f[4]); return "" }
		return "", nil
	case config && len(f) == 5 && strings.HasPrefix(l, "crypto key zeroize "):
		if x.keys[f[4]] != f[3] {
			return "% Error: fake: no such key pair", nil
		}
		s.mode, s.yes = "question", func() string { delete(x.keys, f[4]); return "" }
		return "", nil
	}
	return "% Error: fake: unknown command", nil
}

func (x *iosXE) config() string {
	var b strings.Builder
	for _, n := range x.names() {
		fmt.Fprintf(&b, "crypto pki trustpoint %s\n rsakeypair %s\n", n, n)
	}
	for _, n := range x.names() {
		if x.points[n] != nil {
			fmt.Fprintf(&b, "crypto pki certificate chain %s\n certificate 01\n  00\n  quit\n", n)
		}
	}
	return b.String() + "ip http secure-trustpoint " + x.point
}
