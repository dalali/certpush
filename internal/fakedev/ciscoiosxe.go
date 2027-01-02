package fakedev

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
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
//   - When an import makes its trustpoint: here with the command, so one that is broken off leaves it empty.
//   - What the HTTPS server does with a certificate that it can't use: with the fault picky, no TLS connection works from then on, until it gets a good one. That is a certificate for an RSA key without the usage key encipherment, or from a CA with another kind of key. An import of one without a subject or without its issuer is refused then.
//   - What becomes of an ECDSA key: here it is taken; with the fault rsa-only the import says nothing and leaves the trustpoint without a certificate.
//   - What a restart brings back: here the trustpoints, key pairs and the HTTPS server's trustpoint as they were at the last "write memory".
//   - The type name of an ECDSA key pair: "ec", as the command reference has it for zeroize.
//
// The certificate listing follows the Catalyst 9300 guide's layout (document
// 223258, 17.12.4): "Certificate  Status: Available" on one line, then
// "Certificate Serial Number (hex):", and the same for the CA certificate.
func init() {
	register(Info{
		Name:     "ciscoiosxe",
		Variants: []string{"privileged", "enable", "scp"},
		Faults: []Fault{
			{"login", "the SSH login is refused"},
			{"import", "the PKCS #12 import is refused"},
			{"commit", "the HTTPS server can't be given the trustpoint"},
			{"other-serial", "the new trustpoint is listed with another certificate's serial number"},
			{"save", "the configuration can't be saved"},
			{"drop-import", "the connection drops in the middle of the import"},
			{"drop-bind", "the connection drops after the HTTPS server got the trustpoint, before its restart"},
			{"drop-restart", "the connection drops while the HTTPS server is off"},
			{"drop-restart-locked", "the connection drops while the HTTPS server is off, and SSH logins are refused from then on"},
			{"drop-restart-rebind", "the connection drops while the HTTPS server is off, and somebody else gives it their own trustpoint"},
			{"drop-status", "the connection drops when the HTTPS server's status is asked"},
			{"drop-save", "the connection drops on \"write memory\", which saves nothing"},
			{"drop-cleanup", "the connection drops when an old trustpoint is removed"},
			{"zeroize", "removing a key pair is refused"},
			{"picky", "a certificate that the HTTPS server can't use goes in, and then no TLS connection works"},
			{"rsa-only", "an import with an ECDSA key leaves an empty trustpoint and no error"},
			{"slow", "every answer takes 30 ms"},
			{"bind-ignored", "the HTTPS server takes the trustpoint command but keeps its old trustpoint"},
			{"stays-off", "the HTTPS server doesn't come back on after it was turned off"},
			{"stale-https", "HTTPS keeps serving its previous leaf despite the new CLI binding"},
		},
	}, newIOSXE)
}

type iosXE struct {
	ciscoState
	ssh     string
	point   string // the HTTPS server's trustpoint
	enabled bool
	flash   map[string][]byte // files that were copied to it

	savedPoint string
}

func newIOSXE(e *Fake) (model, error) {
	first, err := factoryCert("ciscoiosxe-first")
	if err != nil {
		return nil, err
	}
	x := &iosXE{ciscoState: ciscoState{e: e, points: map[string]*tls.Certificate{"theirs": &first}, keys: map[string]string{"theirs": "rsa"}},
		point: "theirs", enabled: true, savedPoint: "theirs", flash: map[string][]byte{}}
	e.scp = func(file string, data []byte) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		if len(x.flash) >= 8 && x.flash[file] == nil {
			return errors.New("a copy to a file system with eight files")
		}
		x.flash[file] = data
		return nil
	}
	x.save()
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
	env := []string{"CERTPUSH_CISCOIOSXE_HOST=" + x.ssh, "CERTPUSH_CISCOIOSXE_USER=" + sshUser, "CERTPUSH_CISCOIOSXE_PASSWORD=" + sshPassword,
		"CERTPUSH_CISCOIOSXE_INSECURE_HOST_KEY=true", "CERTPUSH_CISCOIOSXE_HTTPS_ADDR=" + x.e.web.addr}
	if x.e.opt.Variant == "scp" {
		env = append(env, "CERTPUSH_CISCOIOSXE_TRANSFER=scp")
	}
	if x.e.opt.Variant == "enable" {
		env = append(env, "CERTPUSH_CISCOIOSXE_ENABLE_PASSWORD="+ciscoEnable)
	}
	return env
}

// reboot brings back what "write memory" saved last. The HTTPS server is on
// there, since certpush saves nothing while it is off.
func (x *iosXE) reboot() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.restore()
	x.point, x.enabled = x.savedPoint, true
	switch c := x.points[x.point]; {
	case c == nil: // nothing was installed when it was saved
		x.e.web.swap(x.e.own)
	case x.unusable(c):
		x.e.web.swap()
	default:
		x.e.web.swap(*c)
	}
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

func (s *iosShell) refuse() string {
	switch s.mode {
	case "paste", "question":
		s.mode = "config"
	case "enable":
		s.mode = "user"
	}
	return "% Error: fake: refused"
}

func (s *iosShell) line(l string) (string, error) {
	x := s.x
	x.mu.Lock()
	defer x.mu.Unlock()
	take := func() string {
		if why := x.importPKCS12(s.name, s.pass, s.paste, "ec"); why != "" {
			return "% Error: fake: " + why
		}
		c := x.points[s.name]
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if x.e.flt.on("picky") && (err != nil || len(leaf.Subject.Names) == 0 || len(c.Certificate) < 2) {
			x.points[s.name] = nil
			delete(x.keys, s.name)
			return "% Error: fake: no subject or no issuer"
		}
		if x.e.flt.on("rsa-only") && x.keys[s.name] != "rsa" {
			x.points[s.name] = nil
			delete(x.keys, s.name)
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
	if x.e.flt.on("slow") {
		time.Sleep(30 * time.Millisecond)
	}
	f := strings.Fields(l)
	config := s.mode == "config"
	switch {
	case l == "terminal length 0":
		return "", nil
	case l == "show ip http server secure status":
		if x.e.flt.on("drop-status") {
			return "", errDrop
		}
		st := "Disabled"
		if x.enabled {
			st = "Enabled"
		}
		return "HTTP secure server status: " + st + "\nHTTP secure server trustpoint: " + x.point, nil
	case l == "show running-config":
		return x.config(), nil
	case strings.HasPrefix(l, "show crypto pki certificates ") && len(f) == 5:
		return x.listing(f[4]), nil
	case strings.HasPrefix(l, "show crypto key mypubkey ") && len(f) == 5:
		return x.showKeys(f[4]), nil
	case l == "write memory":
		if x.e.flt.on("drop-save") {
			return "", errDrop
		}
		if x.e.flt.on("save") {
			return "fake: not saved", nil
		}
		x.save()
		x.savedPoint = x.point
		return "[OK]", nil
	case l == "configure terminal":
		s.mode = "config"
		return "", nil
	case l == "end":
		s.mode = "exec"
		return "", nil
	case config && len(f) == 8 && strings.HasPrefix(l, "crypto pki import ") && f[4] == "pkcs12" && f[5] == "terminal" && f[6] == "password":
		x.begin(f[3])
		s.mode, s.name, s.pass, s.paste = "paste", f[3], f[7], nil
		return "fake: paste it, then \"quit\" on a line by itself:", nil
	case config && len(f) == 8 && strings.HasPrefix(l, "crypto pki import ") && f[4] == "pkcs12" && f[6] == "password":
		file, ok := x.flash[f[5]]
		if !ok {
			return "% Error: fake: no such file", nil
		}
		x.begin(f[3])
		s.name, s.pass, s.paste = f[3], f[7], []string{base64.StdEncoding.EncodeToString(file)}
		if _, have := x.keys[s.name]; have {
			s.mode, s.yes = "question", take
			return "", nil
		}
		return take(), nil
	case len(f) == 3 && strings.HasPrefix(l, "delete /force "):
		if x.flash[f[2]] == nil {
			return "% Error: fake: no such file", nil
		}
		delete(x.flash, f[2])
		return "", nil
	case config && len(f) == 4 && strings.HasPrefix(l, "ip http secure-trustpoint "):
		if x.points[f[3]] == nil || x.e.flt.on("commit") {
			return "% Error: fake: can't use " + f[3], nil
		}
		if x.e.flt.on("bind-ignored") {
			return "", nil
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
		if x.e.flt.on("drop-restart-rebind") {
			x.point = "theirs"
			return "", errDrop
		}
		return "", nil
	case config && l == "ip http secure-server":
		if x.e.flt.on("stays-off") {
			return "", nil
		}
		if c := x.points[x.point]; !x.enabled && c != nil && !x.e.flt.on("stale-https") {
			if x.unusable(c) {
				x.e.web.swap()
			} else {
				x.e.web.serve(*c)
			}
		}
		x.enabled = true
		return "", nil
	case config && len(f) == 5 && strings.HasPrefix(l, "no crypto pki trustpoint "):
		if x.e.flt.on("drop-cleanup") && f[4] != s.name {
			return "", errDrop
		}
		s.mode, s.yes = "question", func() string { delete(x.points, f[4]); return "" }
		return "", nil
	case config && len(f) == 5 && strings.HasPrefix(l, "crypto key zeroize "):
		if x.keys[f[4]] != f[3] {
			return "% Error: fake: no such key pair", nil
		}
		if x.e.flt.on("zeroize") {
			return "% Error: fake: key pair kept", nil
		}
		s.mode, s.yes = "question", func() string { delete(x.keys, f[4]); return "" }
		return "", nil
	}
	return "% Error: fake: unknown command", nil
}

// unusable says whether the HTTPS server can't work with c.
func (x *iosXE) unusable(c *tls.Certificate) bool {
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil || !x.e.flt.on("picky") {
		return err != nil
	}
	_, rsaKey := c.PrivateKey.(*rsa.PrivateKey)
	return rsaKey && (leaf.KeyUsage&x509.KeyUsageKeyEncipherment == 0 || !rsaSigned(leaf))
}

// begin makes the trustpoint that an import is for.
func (x *iosXE) begin(name string) {
	if _, have := x.points[name]; !have {
		x.points[name] = nil
	}
}

// inventory is ciscoState's, and the files.
func (x *iosXE) inventory() (ours int, others []string) {
	ours, others = x.ciscoState.inventory()
	x.mu.Lock()
	defer x.mu.Unlock()
	return ours + len(x.flash), others
}

// listing answers "show crypto pki certificates <tp>".
func (x *iosXE) listing(name string) string {
	c := x.points[name]
	if c == nil {
		return ""
	}
	serial := "0"
	if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
		serial = strings.ToUpper(leaf.SerialNumber.Text(16))
	}
	if name != "theirs" && x.e.flt.on("other-serial") {
		serial = "0BAD"
	}
	return "Certificate  Status: Available\n  Certificate Serial Number (hex): " + serial +
		"\n  fake: one with its key\n\nCA Certificate  Status: Available\n  Certificate Serial Number (hex): 01\n  fake: its issuer"
}

func (x *iosXE) config() string {
	var b strings.Builder
	for _, n := range x.names() {
		fmt.Fprintf(&b, "crypto pki trustpoint %s\n", n)
		if x.keys[n] != "" {
			fmt.Fprintf(&b, " rsakeypair %s\n", n)
		}
	}
	for _, n := range x.names() {
		if x.points[n] != nil {
			fmt.Fprintf(&b, "crypto pki certificate chain %s\n certificate 01\n  00\n  quit\n", n)
		}
	}
	return b.String() + "ip http secure-trustpoint " + x.point
}
