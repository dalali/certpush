package ciscoasa

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/pkcs12"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// asa is a fake ASA CLI. It replays the prompts and messages Cisco documents
// in "Install and renew certificates on ASA managed by CLI" (document 220282,
// ASAv 9.18) and the ASA command reference:
//
//	ASAv(config)# crypto ca import TP-PKCS12 pkcs12 cisco123
//	Enter the base 64 encoded pkcs12.
//	End with the word "quit" on a line by itself:
//	...
//	quit
//	Trustpoint CA certificate accepted.
//	INFO: Import PKCS12 operation completed successfully.
//
// "ssl trust-point <tp> [<if>]" keeps one entry per interface and one
// without; removing a trustpoint removes its ssl trust-point entries.
type asa struct {
	mu        sync.Mutex
	srv       *sshxtest.Server
	host      string
	mode      string // "exec", "user", "enable-pw", "config", "tp", "paste"
	enablePW  string
	tps       map[string]*tp
	order     []string
	ssl       map[string]string // interface ("" = fallback) -> trustpoint
	keys      map[string]string // key pair name -> "rsa" / "ecdsa"
	paste     []string
	pasteTP   string
	pastePass string
	// importErr makes the import fail with this message.
	importErr string
	// sameKeyAs makes the next import reuse an existing key pair, as Cisco
	// documents: "WARNING: Identical public key already exists as <tp>".
	sameKeyAs     string
	imported      [][]*pem.Block
	saves         int
	crlf          bool
	saveWithoutOK bool
}

type tp struct {
	cert    bool
	keypair string
}

func newASA(t *testing.T) *asa {
	a := &asa{srv: sshxtest.Start(t), host: "asa", mode: "exec", tps: map[string]*tp{}, ssl: map[string]string{}, keys: map[string]string{}}
	a.srv.Prompt = "asa# "
	a.srv.OnLine = a.line
	return a
}

func (a *asa) addTP(name string, cert bool, iface ...string) {
	a.tps[name] = &tp{cert: cert, keypair: name}
	a.order = append(a.order, name)
	a.keys[name] = "rsa"
	for _, i := range iface {
		a.ssl[i] = name
	}
}

func (a *asa) prompt() string {
	switch a.mode {
	case "user":
		return a.host + "> "
	case "enable-pw":
		return "Password: "
	case "config":
		return a.host + "(config)# "
	case "tp":
		return a.host + "(config-ca-trustpoint)# "
	case "paste":
		return ""
	}
	return a.host + "# "
}

func (a *asa) line(l string) (out string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() {
		a.srv.Prompt = a.prompt()
		if a.crlf {
			out = strings.ReplaceAll(out, "\n", "\r\n")
		}
	}()
	if a.mode == "paste" {
		if l != "quit" {
			a.paste = append(a.paste, l)
			return ""
		}
		a.mode = "config"
		return a.finishImport()
	}
	if a.mode == "enable-pw" {
		if l == a.enablePW {
			a.mode = "exec"
			return ""
		}
		a.mode = "user"
		return "Invalid password"
	}
	f := strings.Fields(l)
	switch {
	case a.mode == "user" && l == "enable":
		a.mode = "enable-pw"
		return ""
	case a.mode == "user":
		return "ERROR: % Invalid input detected at '^' marker."
	case l == "terminal pager 0":
		return ""
	case l == "show running-config":
		return a.running()
	case l == "show running-config ssl":
		return a.sslConfig()
	case strings.HasPrefix(l, "show crypto ca certificates "):
		if t := a.tps[f[4]]; t != nil && t.cert {
			return "Certificate\n  Status: Available\n  Certificate Serial Number: 0412\n  Associated Trustpoints: " + f[4] +
				"\n\nCA Certificate\n  Status: Available\n  Associated Trustpoints: " + f[4]
		}
		return ""
	case strings.HasPrefix(l, "show crypto key mypubkey "):
		var b strings.Builder
		for _, k := range sortedKeys(a.keys) {
			if a.keys[k] == f[4] {
				fmt.Fprintf(&b, "Key pair was generated at: 10:00:00 UTC Jan 1 2027\nKey name: %s\n Usage: General Purpose Key\n\n", k)
			}
		}
		return b.String()
	case l == "write memory":
		a.saves++
		if a.saveWithoutOK {
			return "Building configuration..."
		}
		return "Building configuration...\nCryptochecksum: 1a2b3c4d 5e6f7a8b 9c0d1e2f 3a4b5c6d\n\n12345 bytes copied in 0.140 secs\n[OK]"
	case l == "configure terminal":
		a.mode = "config"
		return ""
	case l == "end":
		a.mode = "exec"
		return ""
	case l == "exit" && a.mode == "tp":
		a.mode = "config"
		return ""
	case a.mode == "config" && len(f) == 4 && f[0] == "crypto" && f[2] == "trustpoint":
		if a.tps[f[3]] == nil {
			a.tps[f[3]] = &tp{}
			a.order = append(a.order, f[3])
		}
		a.mode = "tp"
		return ""
	case a.mode == "config" && len(f) == 6 && strings.HasPrefix(l, "crypto ca import ") && f[4] == "pkcs12":
		a.mode, a.paste, a.pasteTP, a.pastePass = "paste", nil, f[3], f[5]
		return "\nEnter the base 64 encoded pkcs12.\nEnd with the word \"quit\" on a line by itself:"
	case a.mode == "config" && len(f) >= 3 && f[0] == "ssl" && f[1] == "trust-point":
		if a.tps[f[2]] == nil {
			return "ERROR: Trustpoint " + f[2] + " not found"
		}
		iface := ""
		if len(f) > 3 {
			iface = f[3]
		}
		a.ssl[iface] = f[2]
		return ""
	case a.mode == "config" && len(f) == 6 && strings.HasPrefix(l, "no crypto ca trustpoint ") && f[5] == "noconfirm":
		delete(a.tps, f[4])
		for i, n := range a.ssl {
			if n == f[4] {
				delete(a.ssl, i)
			}
		}
		return ""
	case a.mode == "config" && len(f) == 7 && strings.HasPrefix(l, "crypto key zeroize ") && f[4] == "label" && f[6] == "noconfirm":
		if a.keys[f[5]] != f[3] {
			return "ERROR: key pair " + f[5] + " not found"
		}
		delete(a.keys, f[5])
		return ""
	}
	return "ERROR: % Invalid input detected at '^' marker."
}

func (a *asa) finishImport() string {
	if a.importErr != "" {
		return a.importErr
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(a.paste, ""))
	if err != nil {
		return "ERROR: Failed to parse pkcs12 message"
	}
	blocks, err := pkcs12.ToPEM(der, a.pastePass)
	if err != nil {
		return "ERROR: Failed to decrypt pkcs12 message"
	}
	a.imported = append(a.imported, blocks)
	t := a.tps[a.pasteTP]
	t.cert = true
	out := "Trustpoint CA certificate accepted.\nWARNING: CA certificates can be used to validate VPN connections,\nby default. Please adjust the validation-usage of this\ntrustpoint to limit the validation scope, if necessary.\n"
	if a.sameKeyAs != "" {
		t.keypair = a.sameKeyAs
		out += "WARNING: Identical public key already exists as " + a.sameKeyAs + "\n"
	} else {
		t.keypair = a.pasteTP
		a.keys[a.pasteTP] = "ecdsa"
	}
	return out + "\nINFO: Import PKCS12 operation completed successfully."
}

func (a *asa) running() string {
	var b strings.Builder
	b.WriteString(": Saved\n:\nASA Version 9.18(1)\n!\nhostname asa\n!\ninterface Management0/0\n nameif management\n!\n")
	for _, n := range a.order {
		t := a.tps[n]
		if t == nil {
			continue
		}
		fmt.Fprintf(&b, "crypto ca trustpoint %s\n", n)
		if t.keypair != "" && t.keypair != n {
			fmt.Fprintf(&b, " keypair %s\n", t.keypair)
		}
		b.WriteString(" no validation-usage\n crl configure\n")
	}
	for _, n := range a.order {
		if t := a.tps[n]; t != nil && t.cert {
			fmt.Fprintf(&b, "crypto ca certificate chain %s\n certificate 0412\n    308203c5 308202ad a0030201\n  quit\n", n)
		}
	}
	b.WriteString(a.sslConfig())
	b.WriteString("\nwebvpn\n enable outside\n anyconnect enable\n: end")
	return b.String()
}

func (a *asa) sslConfig() string {
	var lines []string
	for _, i := range sortedKeys(a.ssl) {
		if i == "" {
			lines = append(lines, "ssl trust-point "+a.ssl[i])
		} else {
			lines = append(lines, "ssl trust-point "+a.ssl[i]+" "+i)
		}
	}
	return "ssl cipher default medium\n" + strings.Join(lines, "\n")
}

func sortedKeys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (a *asa) cmds() []string { return a.srv.Lines() }

func (a *asa) sent(prefix string) bool {
	for _, l := range a.cmds() {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

// certificate makes a leaf (expiry 2027-05-11, serial ending EF012345)
// signed by an intermediate.
func certificate(t *testing.T) certpush.Certificate {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "Test R1"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	ca, _ = x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: new(big.Int).SetBytes([]byte{0x04, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45}),
		Subject: pkix.Name{CommonName: "vpn.example.com"}, DNSNames: []string{"vpn.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Date(2027, 5, 11, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	return certpush.Certificate{
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		ChainPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		KeyPEM:   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}),
	}
}

const newTP = "certpush-20270511-EF012345"

func dev(t *testing.T, a *asa, mod func(*Config)) *Device {
	t.Helper()
	c := Config{SSH: sshx.Config{Host: a.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}, Timeout: 5 * time.Second}
	if mod != nil {
		mod(&c)
	}
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFirstInstallAndCleanup(t *testing.T) {
	a := newASA(t)
	a.addTP("certpush-20270210-11111111", true, "") // previous certpush cert, fallback
	a.addTP("certpush-20261101-22222222", true)     // older, unused
	a.addTP("ASDM_TrustPoint0", true, "outside")    // not ours
	if err := dev(t, a, nil).Install(context.Background(), certificate(t)); err != nil {
		t.Fatalf("%v\nlines:\n%s", err, strings.Join(a.cmds(), "\n"))
	}
	if a.ssl[""] != newTP || a.ssl["outside"] != "ASDM_TrustPoint0" {
		t.Fatalf("ssl bindings %v", a.ssl)
	}
	if len(a.imported) != 1 {
		t.Fatalf("imports: %d", len(a.imported))
	}
	var certs, keys int
	for _, b := range a.imported[0] {
		if b.Type == "CERTIFICATE" {
			certs++
		} else {
			keys++
		}
	}
	if certs != 2 || keys != 1 {
		t.Fatalf("PKCS #12 held %d certificates and %d keys", certs, keys)
	}
	for _, old := range []string{"certpush-20270210-11111111", "certpush-20261101-22222222"} {
		if a.tps[old] != nil || a.keys[old] != "" {
			t.Errorf("%s not removed", old)
		}
	}
	if a.tps["ASDM_TrustPoint0"] == nil || a.keys["ASDM_TrustPoint0"] == "" {
		t.Error("removed a trustpoint certpush did not create")
	}
	if a.saves != 2 {
		t.Errorf("write memory ran %d times, want 2 (after binding, after cleanup)", a.saves)
	}
	// The binding is saved before anything old is removed.
	var order []string
	for _, l := range a.cmds() {
		if l == "write memory" || strings.HasPrefix(l, "no crypto ca trustpoint") || strings.HasPrefix(l, "ssl trust-point") {
			order = append(order, strings.Fields(l)[0])
		}
	}
	if strings.Join(order, ",") != "ssl,write,no,no,write" {
		t.Errorf("order %v", order)
	}
}

func TestImportPasteAndSaveWithCRLF(t *testing.T) {
	// Cisco doc 220282 shows the PKCS #12 paste terminated by a separate
	// "quit" line. Exercise that interaction with CRLF responses from ASA.
	for _, tc := range []struct {
		name          string
		interfaces    []string
		saveWithoutOK bool
	}{
		{name: "fallback"},
		{name: "per interface", interfaces: []string{"inside", "outside"}},
		{name: "save not confirmed", saveWithoutOK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			a.crlf, a.saveWithoutOK = true, tc.saveWithoutOK
			const old = "certpush-20270210-11111111"
			a.addTP(old, true, "")
			d := dev(t, a, func(c *Config) { c.Interfaces = tc.interfaces })
			err := d.Install(context.Background(), certificate(t))
			if tc.saveWithoutOK {
				if err == nil || !strings.Contains(err.Error(), "write memory did not report [OK]") ||
					a.tps[old] == nil || a.saves != 1 {
					t.Fatalf("unconfirmed save should be reported and preserve the old trustpoint: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if len(a.imported) != 1 || len(a.paste) < 2 || a.tps[newTP] == nil || !a.tps[newTP].cert {
				t.Fatal("CRLF paste did not import a multi-line PKCS #12 bundle")
			}
			if len(tc.interfaces) == 0 {
				if a.ssl[""] != newTP {
					t.Fatal("fallback trustpoint was not applied")
				}
			} else {
				if a.ssl[""] != old || a.ssl["inside"] != newTP || a.ssl["outside"] != newTP {
					t.Fatalf("per-interface configuration replaced the fallback: %v", a.ssl)
				}
			}
			if a.saves == 0 {
				t.Fatal("binding was not followed by write memory")
			}
		})
	}
}

func TestRerunSameCertificate(t *testing.T) {
	a := newASA(t)
	a.addTP(newTP, true, "")
	a.keys[newTP] = "ecdsa"
	if err := dev(t, a, nil).Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	if a.sent("crypto ca import") || a.sent("crypto ca trustpoint") {
		t.Fatal("imported again on a rerun")
	}
	if a.ssl[""] != newTP || a.saves != 1 {
		t.Fatalf("ssl %v saves %d", a.ssl, a.saves)
	}
}

func TestInterfacesKeepOtherBindings(t *testing.T) {
	a := newASA(t)
	a.addTP("certpush-20270210-11111111", true, "outside", "management")
	if err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside", "inside"} }).Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	if a.ssl["outside"] != newTP || a.ssl["inside"] != newTP {
		t.Fatalf("ssl %v", a.ssl)
	}
	// Still bound on management, so it must stay.
	if a.tps["certpush-20270210-11111111"] == nil || a.ssl["management"] != "certpush-20270210-11111111" {
		t.Fatal("removed a trustpoint that is still bound")
	}
}

func TestSameKeyReused(t *testing.T) {
	a := newASA(t)
	a.addTP("certpush-20270210-11111111", true, "")
	a.sameKeyAs = "certpush-20270210-11111111"
	if err := dev(t, a, nil).Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	if a.tps["certpush-20270210-11111111"] != nil {
		t.Fatal("old trustpoint kept")
	}
	if a.keys["certpush-20270210-11111111"] == "" {
		t.Fatal("zeroized the key pair the new trustpoint uses")
	}
}

func TestImportError(t *testing.T) {
	a := newASA(t)
	a.addTP("certpush-20270210-11111111", true, "")
	a.importErr = "ERROR: Failed to parse pkcs12 message"
	err := dev(t, a, nil).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "Failed to parse pkcs12") {
		t.Fatalf("got %v", err)
	}
	if a.pastePass == "" || strings.Contains(err.Error(), a.pastePass) {
		t.Fatalf("passphrase %q in error %v", a.pastePass, err)
	}
	if a.sent("ssl trust-point") || a.saves != 0 {
		t.Fatal("bound or saved after a failed import")
	}
	if a.tps[newTP] != nil {
		t.Fatal("left an empty trustpoint behind")
	}
	if a.ssl[""] != "certpush-20270210-11111111" || a.tps["certpush-20270210-11111111"] == nil {
		t.Fatal("touched the certificate in use")
	}
}

func TestEnable(t *testing.T) {
	a := newASA(t)
	a.mode, a.enablePW = "user", "en4ble"
	a.srv.Prompt = "asa> "
	if err := dev(t, a, nil).Install(context.Background(), certificate(t)); err == nil || !strings.Contains(err.Error(), "enable password") {
		t.Fatalf("without enable password: %v", err)
	}
	a2 := newASA(t)
	a2.mode, a2.enablePW = "user", "en4ble"
	a2.srv.Prompt = "asa> "
	if err := dev(t, a2, func(c *Config) { c.EnablePassword = "en4ble" }).Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	if a2.ssl[""] != newTP {
		t.Fatal("not bound")
	}
}

func TestBindingNotApplied(t *testing.T) {
	a := newASA(t)
	orig := a.srv.OnLine
	a.srv.OnLine = func(l string) string {
		if strings.HasPrefix(l, "ssl trust-point") {
			a.srv.Prompt = "asa(config)# "
			return "" // silently ignored
		}
		return orig(l)
	}
	if err := dev(t, a, nil).Install(context.Background(), certificate(t)); err == nil || !strings.Contains(err.Error(), "not in the running configuration") {
		t.Fatalf("got %v", err)
	}
	if a.saves != 0 {
		t.Fatal("saved without the binding")
	}
}

func TestConfig(t *testing.T) {
	for _, p := range []string{"1abc", "a b", "a;b", strings.Repeat("a", 40)} {
		if _, err := New(Config{SSH: sshx.Config{Host: "h", User: "u"}, NamePrefix: p}); err == nil {
			t.Errorf("prefix %q accepted", p)
		}
	}
	if _, err := New(Config{SSH: sshx.Config{Host: "h", User: "u"}, Interfaces: []string{"out side"}}); err == nil {
		t.Error("bad interface accepted")
	}
	t.Setenv("CERTPUSH_CISCOASA_HOST", "asa.example.com")
	t.Setenv("CERTPUSH_CISCOASA_USER", "admin")
	t.Setenv("CERTPUSH_CISCOASA_PASSWORD", "pw")
	t.Setenv("CERTPUSH_CISCOASA_INTERFACES", "outside, inside")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil || d.Address() != "asa.example.com:443" || strings.Join(c.Interfaces, ",") != "outside,inside" {
		t.Fatalf("%v %v %v", err, d, c.Interfaces)
	}
}
