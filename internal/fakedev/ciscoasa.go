package fakedev

import (
	"crypto/tls"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"strings"
)

// Written from these public documents:
//   - https://www.cisco.com/c/en/us/support/docs/security/vpn-client-tools/220282-install-and-renew-certificates-on-asa-ma.html (the import and binding commands)
//   - https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/basic-certs.html (trustpoint prompt mode)
//   - https://www3-realm.cisco.com/en/US/docs/security/asa/command-reference/c7.html (crypto ca import, crypto ca trustpoint)
//   - https://www3-realm.cisco.com/en/US/docs/security/asa/command-reference/c8.html (crypto key zeroize)
//   - https://www3-realm.cisco.com/en/US/docs/security/asa/command-reference/s20.html (ssl trust-point: per interface, with a fallback; gone with its trustpoint)
//   - https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-params.html (more than one trustpoint on an interface)
//   - https://community.cisco.com/t5/network-security/anyconnect-ssl-using-wrong-certificate/m-p/2809334 (an elliptic curve certificate goes first)
//
// The text it answers is this fake's own, apart from the phrases the
// provider looks for: "quit" on a line by itself, "successfully", "[OK]", "Certificate", "Key name:" and a leading
// "ERROR:".
//
// What the documents leave open:
//   - Whether open sessions notice a new binding: here only new connections get the new certificate, at once.
//   - Whether a second trustpoint takes the first one's place: here only if both have the same key type, the harder case for a change of key type.
//   - What an import into a trustpoint that has a certificate does: here it is refused.
//   - What a restart brings back: here the trustpoints, key pairs and bindings as they were at the last "write memory".
func init() {
	register(Info{
		Name:     "ciscoasa",
		Variants: []string{"fallback", "interfaces", "enable"},
		Faults: []Fault{
			{"login", "the SSH login is refused"},
			{"import", "the PKCS #12 import is refused"},
			{"commit", "the certificate can't be bound to the web server"},
			{"commit-second", "the certificate can't be bound to the second interface, \"inside\""},
			{"other-serial", "the new trustpoint is listed with another certificate's serial number"},
			{"save", "the configuration can't be saved"},
			{"drop-import", "the connection drops in the middle of the import"},
			{"drop-bind", "the connection drops right after the certificate is bound"},
		},
	}, newASA)
}

type asa struct {
	ciscoState
	ssh string
	ssl map[asaSlot]string // trustpoint

	savedSSL map[asaSlot]string
}

// asaSlot is one ssl trust-point entry: an interface, "" for the fallback,
// has one for each key type here.
type asaSlot struct{ iface, key string }

func newASA(e *Fake) (model, error) {
	first, err := factoryCert("ciscoasa-first")
	if err != nil {
		return nil, err
	}
	a := &asa{ciscoState: ciscoState{e: e, points: map[string]*tls.Certificate{"theirs": &first}, keys: map[string]string{"theirs": "rsa"}},
		ssl: map[asaSlot]string{{"", "rsa"}: "theirs"}}
	a.save()
	a.savedSSL = maps.Clone(a.ssl)
	a.ssh, err = e.serveShell(func() shell {
		s := &asaShell{a: a, mode: "exec"}
		if e.opt.Variant == "enable" {
			s.mode = "user"
		}
		return s
	})
	return a, err
}

func (a *asa) env(string) []string {
	env := []string{"CERTPUSH_CISCOASA_HOST=" + a.ssh, "CERTPUSH_CISCOASA_USER=" + sshUser, "CERTPUSH_CISCOASA_PASSWORD=" + sshPassword,
		"CERTPUSH_CISCOASA_INSECURE_HOST_KEY=true", "CERTPUSH_CISCOASA_HTTPS_ADDR=" + a.e.web.addr}
	switch a.e.opt.Variant {
	case "interfaces":
		env = append(env, "CERTPUSH_CISCOASA_INTERFACES=outside,inside")
	case "enable":
		env = append(env, "CERTPUSH_CISCOASA_ENABLE_PASSWORD="+ciscoEnable)
	}
	return env
}

func (a *asa) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	fmt.Fprintln(w, "certpush Cisco ASA fake: the outside interface")
}

// reboot brings back what "write memory" saved last.
func (a *asa) reboot() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.restore()
	a.ssl = maps.Clone(a.savedSSL)
	a.e.web.swap(a.e.own) // unless one was saved
	a.serve()
}

// serve gives new connections on the outside interface its certificate.
func (a *asa) serve() {
	for _, slot := range []asaSlot{{"outside", "ecdsa"}, {"outside", "rsa"}, {"", "ecdsa"}, {"", "rsa"}} {
		if c := a.points[a.ssl[slot]]; c != nil {
			a.e.web.swap(*c)
			return
		}
	}
}

type asaShell struct {
	a          *asa
	mode       string // user, enable, exec, config, point, paste
	name, pass string
	paste      []string
}

func (s *asaShell) prompt() string {
	switch s.mode {
	case "user":
		return "fake> "
	case "enable":
		return "Password: "
	case "config":
		return "fake(config)# "
	case "point":
		// ASA 9.20 Digital Certificates guide shows this trustpoint mode.
		return "fake(config-ca-trustpoint)# "
	case "paste":
		return ""
	}
	return "fake# "
}

func (s *asaShell) refuse() string {
	switch s.mode {
	case "paste":
		s.mode = "config"
	case "enable":
		s.mode = "user"
	}
	return "ERROR: fake: refused"
}

func (s *asaShell) line(l string) (string, error) {
	a := s.a
	a.mu.Lock()
	defer a.mu.Unlock()
	switch s.mode {
	case "paste":
		if l != "quit" {
			s.paste = append(s.paste, l)
			if a.e.flt.on("drop-import") {
				return "", errDrop
			}
			return "", nil
		}
		s.mode = "config"
		if why := a.importPKCS12(s.name, s.pass, s.paste, "ecdsa"); why != "" {
			return "ERROR: fake: " + why, nil
		}
		return "fake: PKCS12 import finished successfully", nil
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
		return "ERROR: fake: enable first", nil
	}
	a.e.log.printf("%s", redactPKCS12(l))
	f := strings.Fields(l)
	config := s.mode == "config"
	switch {
	case l == "terminal pager 0":
		return "", nil
	case l == "show running-config":
		return a.config(), nil
	case l == "show running-config ssl":
		return a.sslConfig(), nil
	case strings.HasPrefix(l, "show crypto ca certificates ") && len(f) == 5:
		return a.showCert(f[4]), nil
	case strings.HasPrefix(l, "show crypto key mypubkey ") && len(f) == 5:
		return a.showKeys(f[4]), nil
	case l == "write memory":
		if a.e.flt.on("save") {
			return "fake: not saved", nil
		}
		a.save()
		a.savedSSL = maps.Clone(a.ssl)
		return "[OK]", nil
	case l == "configure terminal":
		s.mode = "config"
		return "", nil
	case l == "end":
		s.mode = "exec"
		return "", nil
	case l == "exit" && s.mode == "point":
		s.mode = "config"
		return "", nil
	case config && len(f) == 4 && strings.HasPrefix(l, "crypto ca trustpoint "):
		if _, have := a.points[f[3]]; !have {
			a.points[f[3]] = nil
		}
		s.mode = "point"
		return "", nil
	case config && len(f) == 6 && strings.HasPrefix(l, "crypto ca import ") && f[4] == "pkcs12":
		if c, have := a.points[f[3]]; !have || c != nil {
			return "ERROR: fake: no empty trustpoint " + f[3], nil
		}
		s.mode, s.name, s.pass, s.paste = "paste", f[3], f[5], nil
		return "fake: paste it, then \"quit\" on a line by itself:", nil
	case config && (len(f) == 3 || len(f) == 4) && strings.HasPrefix(l, "ssl trust-point "):
		if a.points[f[2]] == nil || a.e.flt.on("commit") || a.e.flt.on("commit-second") && len(f) == 4 && f[3] == "inside" && strings.HasPrefix(f[2], "certpush") {
			return "ERROR: fake: can't use " + f[2], nil
		}
		iface := ""
		if len(f) == 4 {
			iface = f[3]
		}
		a.ssl[asaSlot{iface, a.keys[f[2]]}] = f[2]
		a.serve()
		if a.e.flt.on("drop-bind") {
			return "", errDrop
		}
		return "", nil
	case config && (len(f) == 4 || len(f) == 5) && strings.HasPrefix(l, "no ssl trust-point "):
		slot := asaSlot{strings.Join(f[4:], ""), a.keys[f[3]]}
		if a.ssl[slot] != f[3] {
			return "ERROR: fake: no such entry", nil
		}
		delete(a.ssl, slot)
		a.serve()
		return "", nil
	case config && len(f) == 6 && strings.HasPrefix(l, "no crypto ca trustpoint ") && f[5] == "noconfirm":
		delete(a.points, f[4])
		for i, n := range a.ssl {
			if n == f[4] {
				delete(a.ssl, i)
			}
		}
		a.serve()
		return "", nil
	case config && len(f) == 7 && strings.HasPrefix(l, "crypto key zeroize ") && f[4] == "label" && f[6] == "noconfirm":
		if a.keys[f[5]] != f[3] {
			return "ERROR: fake: no such key pair", nil
		}
		delete(a.keys, f[5])
		return "", nil
	}
	return "ERROR: fake: unknown command", nil
}

func (a *asa) config() string {
	var b strings.Builder
	for _, n := range a.names() {
		fmt.Fprintf(&b, "crypto ca trustpoint %s\n", n)
		if a.keys[n] != "" {
			fmt.Fprintf(&b, " keypair %s\n", n)
		}
	}
	for _, n := range a.names() {
		if a.points[n] != nil {
			fmt.Fprintf(&b, "crypto ca certificate chain %s\n certificate 01\n    00\n  quit\n", n)
		}
	}
	return b.String() + a.sslConfig()
}

func (a *asa) sslConfig() string {
	var lines []string
	for slot, n := range a.ssl {
		lines = append(lines, strings.TrimSpace("ssl trust-point "+n+" "+slot.iface))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}
