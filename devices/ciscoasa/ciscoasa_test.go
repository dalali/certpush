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
	"errors"
	"fmt"
	"maps"
	"math/big"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/pkcs12"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/ciscocli"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// asa is a fake ASA CLI, written in our own words from Cisco's public
// "Install and renew certificates on ASA managed by CLI" (document 220282,
// ASAv 9.18) and the ASA command reference. It keeps only the short phrases
// certpush reads: the paste prompt ends in "quit" on a line by itself, and
// a good import says "successfully".
// Everything else it prints is its own filler text.
//
// "ssl trust-point <tp> [<if>]" keeps one entry per interface and one
// without. A second one stays beside the first when its key type is another:
// Cisco's documents leave that open, and it is the harder case. And "no ssl trust-point <tp> [<if>]" removes one; removing a
// trustpoint removes its ssl trust-point entries.
type asa struct {
	mu        sync.Mutex
	srv       *sshxtest.Server
	host      string
	mode      string // "exec", "user", "enable-pw", "config", "tp", "paste"
	enablePW  string
	tps       map[string]*tp
	order     []string
	ssl       map[string]string // binding suffix ("" = fallback) -> trustpoint
	sslRSA    map[string]string // the same, for trustpoints with an RSA key
	keys      map[string]string // key pair name -> "rsa" / "ecdsa"
	paste     []string
	pasteTP   string
	pastePass string
	// importErr makes the import fail with this message.
	importErr string
	// quietImport takes the certificate but reports nothing.
	quietImport bool
	// sameKeyAs makes the next import reuse an existing key pair, which
	// Cisco documents as a warning naming the trustpoint that has it.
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
	a := &asa{srv: sshxtest.Start(t), host: "asa", mode: "exec", tps: map[string]*tp{}, ssl: map[string]string{}, sslRSA: map[string]string{}, keys: map[string]string{}}
	a.srv.Prompt = "asa# "
	a.srv.OnLine = a.line
	return a
}

func (a *asa) addTP(name string, cert bool, iface ...string) {
	a.tps[name] = &tp{cert: cert, keypair: name}
	a.order = append(a.order, name)
	a.keys[name] = "ecdsa"
	for _, i := range iface {
		a.ssl[i] = name
	}
}

// addRSA is addTP for a trustpoint with an RSA key.
func (a *asa) addRSA(name string, iface ...string) {
	a.addTP(name, true)
	a.keys[name] = "rsa"
	for _, i := range iface {
		a.sslRSA[i] = name
	}
}

// slots holds the entries of the trustpoint's key type.
func (a *asa) slots(name string) map[string]string {
	if t := a.tps[name]; t != nil && a.keys[t.keypair] == "rsa" {
		return a.sslRSA
	}
	return a.ssl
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
		return "fake: wrong enable password"
	}
	f := strings.Fields(l)
	switch {
	case a.mode == "user" && l == "enable":
		a.mode = "enable-pw"
		return ""
	case a.mode == "user":
		return "ERROR: fake: unknown command"
	case l == "terminal pager 0":
		return ""
	case l == "show running-config":
		return a.running()
	case l == "show running-config ssl":
		return a.sslConfig()
	case strings.HasPrefix(l, "show crypto ca certificates "):
		if t := a.tps[f[4]]; t != nil && t.cert {
			return "Certificate\n  Associated Trustpoints: " + f[4] +
				"\n\nCA Certificate\n  Associated Trustpoints: " + f[4]
		}
		return ""
	case strings.HasPrefix(l, "show crypto key mypubkey "):
		var b strings.Builder
		for _, k := range sortedKeys(a.keys) {
			if a.keys[k] == f[4] {
				fmt.Fprintf(&b, "Key name: %s\n\n", k)
			}
		}
		return b.String()
	case l == "write memory":
		a.saves++
		if a.saveWithoutOK {
			return "fake: saving"
		}
		return "fake: saving\n[OK]"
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
		return "\nfake: paste, then \"quit\" on a line by itself:"
	case a.mode == "config" && len(f) >= 3 && f[0] == "ssl" && f[1] == "trust-point":
		if a.tps[f[2]] == nil {
			return "ERROR: fake: no trustpoint " + f[2]
		}
		// Cisco ASA 9.20 VPN Configuration Guide, General VPN Parameters:
		// plain-interface, load-balancing and domain bindings are separate.
		a.slots(f[2])[strings.Join(f[3:], " ")] = f[2]
		return ""
	case a.mode == "config" && len(f) >= 4 && f[0] == "no" && f[1] == "ssl" && f[2] == "trust-point":
		iface := strings.Join(f[4:], " ")
		if a.slots(f[3])[iface] != f[3] {
			return "ERROR: fake: no such ssl trust-point entry"
		}
		delete(a.slots(f[3]), iface)
		return ""
	case a.mode == "config" && len(f) == 6 && strings.HasPrefix(l, "no crypto ca trustpoint ") && f[5] == "noconfirm":
		delete(a.tps, f[4])
		for _, m := range []map[string]string{a.ssl, a.sslRSA} {
			for i, n := range m {
				if n == f[4] {
					delete(m, i)
				}
			}
		}
		return ""
	case a.mode == "config" && len(f) == 7 && strings.HasPrefix(l, "crypto key zeroize ") && f[4] == "label" && f[6] == "noconfirm":
		if a.keys[f[5]] != f[3] {
			return "ERROR: fake: no key pair " + f[5]
		}
		delete(a.keys, f[5])
		return ""
	}
	return "ERROR: fake: unknown command"
}

func (a *asa) finishImport() string {
	if a.importErr != "" {
		return a.importErr
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(a.paste, ""))
	if err != nil {
		return "ERROR: fake: PKCS12 unreadable"
	}
	blocks, err := pkcs12.ToPEM(der, a.pastePass)
	if err != nil {
		return "ERROR: fake: PKCS12 password wrong"
	}
	a.imported = append(a.imported, blocks)
	t := a.tps[a.pasteTP]
	t.cert = true
	out := "(fake device: CA certificate taken)\n"
	if a.sameKeyAs != "" {
		t.keypair = a.sameKeyAs
		out += "fake: same public key already held by " + a.sameKeyAs + "\n"
	} else {
		t.keypair = a.pasteTP
		a.keys[a.pasteTP] = "ecdsa"
	}
	if a.quietImport {
		return out
	}
	return out + "\nfake: PKCS12 import finished successfully"
}

func (a *asa) running() string {
	var b strings.Builder
	b.WriteString("hostname asa\n!\ninterface Management0/0\n nameif management\n!\n")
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
	for _, m := range []map[string]string{a.sslRSA, a.ssl} {
		for _, i := range sortedKeys(m) {
			lines = append(lines, strings.TrimSpace("ssl trust-point "+m[i]+" "+i))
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
	c := Config{SSH: sshx.Config{Host: a.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}, Timeout: 10 * time.Second}
	if mod != nil {
		mod(&c)
	}
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	d.verify = func(context.Context, string, string, []byte) error { return nil }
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
				if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "write memory did not report [OK]") ||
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

// An earlier certificate of the other key type goes from the interfaces this
// run binds, or clients could go on getting it. Entries certpush didn't make,
// or made with another prefix, stay, and so do other interfaces' entries.
func TestOtherKeyTypeIsTakenOff(t *testing.T) {
	const old, longer, theirs = "certpush-20270210-11111111", "certpush-rsa-20270210-33333333", "ASDM_TrustPoint0"
	for _, tc := range []struct {
		name       string
		interfaces []string
		keepOld    bool
		rsa, want  map[string]string // RSA entries before and after
		gone       bool              // the old trustpoint is removed
	}{
		{name: "fallback", rsa: map[string]string{"": old}, want: map[string]string{}, gone: true},
		{name: "interfaces", interfaces: []string{"outside", "inside"}, rsa: map[string]string{"outside": old, "inside": theirs}, want: map[string]string{"inside": theirs}, gone: true},
		{name: "another interface still has it", interfaces: []string{"outside"}, rsa: map[string]string{"outside": old, "management": old}, want: map[string]string{"management": old}},
		{name: "another prefix", rsa: map[string]string{"": longer}, want: map[string]string{"": longer}, gone: true},
		{name: "old certificates are kept", keepOld: true, rsa: map[string]string{"": old}, want: map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			for _, n := range []string{old, longer, theirs} {
				a.addRSA(n)
			}
			maps.Copy(a.sslRSA, tc.rsa)
			d := dev(t, a, func(c *Config) { c.Interfaces, c.KeepOld = tc.interfaces, tc.keepOld })
			// Twice: the second run finds everything done.
			for range 2 {
				if err := d.Install(context.Background(), certificate(t)); err != nil {
					t.Fatal(err)
				}
			}
			if !maps.Equal(a.sslRSA, tc.want) {
				t.Errorf("RSA entries are %v, want %v", a.sslRSA, tc.want)
			}
			ifaces := tc.interfaces
			if len(ifaces) == 0 {
				ifaces = []string{""}
			}
			for _, i := range ifaces {
				if a.ssl[i] != newTP {
					t.Errorf("%s isn't on the new trustpoint: %v", i, a.ssl)
				}
			}
			if (a.tps[old] == nil) != tc.gone || a.tps[longer] == nil || a.tps[theirs] == nil {
				t.Errorf("trustpoints left: %v", sortedKeys(a.keys))
			}
			if a.saves == 0 {
				t.Error("not saved")
			}
		})
	}
}

// A run that was cut off between the two steps left both entries: the next
// run with the same certificate finishes it.
func TestOtherKeyTypeLeftByACutOffRun(t *testing.T) {
	a := newASA(t)
	a.addRSA("certpush-20270210-11111111", "")
	a.addTP(newTP, true, "")
	if err := dev(t, a, nil).Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	if len(a.sslRSA) != 0 || a.ssl[""] != newTP || a.sent("crypto ca import") || a.saves == 0 {
		t.Fatalf("RSA entries %v, others %v, %d saves", a.sslRSA, a.ssl, a.saves)
	}
}

// A refused step puts every entry back as it was, of both key types.
func TestOtherKeyTypeRefusedIsPutBack(t *testing.T) {
	const old = "certpush-20270210-11111111"
	for _, tc := range []struct {
		name, line string
		answer     string
		want       string
	}{
		{"a later binding", "ssl trust-point " + newTP + " inside", "ERROR: fake: interface refused", "device reported an error"},
		{"taking the old one off", "no ssl trust-point " + old + " inside", "ERROR: fake: interface refused", "device reported an error"},
		{"a later binding, without a word", "ssl trust-point " + newTP + " inside", "", "is not in the running configuration after setting it"},
		{"taking the old one off, without a word", "no ssl trust-point " + old + " inside", "", "is still in the running configuration after removing it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			a.addRSA(old, "outside", "inside")
			orig := a.srv.OnLine
			a.srv.OnLine = func(l string) string {
				if l == tc.line {
					a.srv.Prompt = "asa(config)# "
					return tc.answer
				}
				return orig(l)
			}
			err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside", "inside"} }).Install(context.Background(), certificate(t))
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "interfaces outside, inside are on their previous ssl trust-point entry again") {
				t.Fatalf("got %v", err)
			}
			if strings.Contains(err.Error(), "ssl cipher") {
				t.Errorf("the error quotes the configuration: %v", err)
			}
			if a.sslRSA["outside"] != old || a.sslRSA["inside"] != old || len(a.ssl) != 0 || a.saves != 0 {
				t.Fatalf("RSA entries %v, others %v, %d saves", a.sslRSA, a.ssl, a.saves)
			}
		})
	}
}

// Somebody else takes the new entry off while the old one goes: that isn't
// saved, nothing is removed, and the old entry comes back.
func TestNewEntryLostMeanwhileIsPutBack(t *testing.T) {
	const old = "certpush-20270210-11111111"
	a := newASA(t)
	a.addRSA(old, "")
	orig := a.srv.OnLine
	a.srv.OnLine = func(l string) string {
		out := orig(l)
		if l == "no ssl trust-point "+old {
			a.mu.Lock()
			delete(a.ssl, "")
			a.mu.Unlock()
		}
		return out
	}
	err := dev(t, a, nil).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "is not in the running configuration after setting it") {
		t.Fatalf("got %v", err)
	}
	if a.sslRSA[""] != old || len(a.ssl) != 0 || a.tps[old] == nil || a.saves != 0 {
		t.Fatalf("RSA entries %v, others %v, %d saves", a.sslRSA, a.ssl, a.saves)
	}
}

// Until clients get the new certificate, the old trustpoint and its key stay.
// The binding is saved all the same, and a later run cleans up.
func TestOldTrustpointStaysUntilTheNewOneIsServed(t *testing.T) {
	const old = "certpush-20270210-11111111"
	a := newASA(t)
	a.addTP(old, true, "")
	d := dev(t, a, nil)
	cert := certificate(t)
	leaf, err := certpush.LeafFromPEM(cert.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	serves := false
	d.verify = func(ctx context.Context, addr, name string, b []byte) error {
		got, err := certpush.LeafFromPEM(b)
		if _, bounded := ctx.Deadline(); err != nil || !got.Equal(leaf) || addr != d.Address() || name != "vpn.example.com" || !bounded {
			t.Errorf("looked for %v at %s as %s, bounded: %t (%v)", got, addr, name, bounded, err)
		}
		if !serves {
			return errors.New("no answer")
		}
		return nil
	}
	if err := d.Install(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if a.ssl[""] != newTP || a.saves != 1 || a.tps[old] == nil || a.keys[old] == "" {
		t.Fatalf("entries %v, %d saves, trustpoints left %v", a.ssl, a.saves, sortedKeys(a.keys))
	}
	serves = true
	if err := d.Install(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if a.tps[old] != nil || a.keys[old] != "" {
		t.Fatal("the later run didn't clean up")
	}
}

// Looking whether clients get the new certificate takes a while. What somebody
// else binds in that time, or between two removals, is not removed.
func TestCleanupLooksAgainBeforeEachRemoval(t *testing.T) {
	const first, second = "certpush-20270101-11111111", "certpush-20270210-22222222"
	bind := func(a *asa, iface, tp string) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.ssl[iface] = tp
	}
	for _, c := range []struct {
		name   string
		during func(*asa)         // while certpush looks at the served certificate
		line   func(*asa, string) // after a command
		left   []string
	}{
		{name: "nothing changes"},
		{name: "one is bound again", during: func(a *asa) { bind(a, "inside", first) }, left: []string{first}},
		{name: "the new one is no longer bound", during: func(a *asa) { bind(a, "", second) }, left: []string{first, second}},
		{name: "the second is bound while the first goes", line: func(a *asa, l string) {
			if l == "no crypto ca trustpoint "+first+" noconfirm" {
				bind(a, "inside", second)
			}
		}, left: []string{second}},
		{name: "the configuration can't be read", during: func(a *asa) {
			orig := a.srv.OnLine
			a.srv.OnLine = func(l string) string {
				if l == "show running-config" {
					return "ERROR: fake: not now"
				}
				return orig(l)
			}
		}, left: []string{first, second}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newASA(t)
			a.addTP(first, true)
			a.addTP(second, true, "")
			if c.line != nil {
				orig := a.srv.OnLine
				a.srv.OnLine = func(l string) string {
					out := orig(l)
					c.line(a, l)
					return out
				}
			}
			d := dev(t, a, nil)
			d.verify = func(context.Context, string, string, []byte) error {
				if c.during != nil {
					c.during(a)
				}
				return nil
			}
			if err := d.Install(context.Background(), certificate(t)); err != nil {
				t.Fatal(err)
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			for _, tp := range []string{first, second} {
				want := contains(c.left, tp)
				if (a.tps[tp] != nil) != want || (a.keys[tp] != "") != want {
					t.Errorf("%s: trustpoint there: %t, key there: %t, want %t", tp, a.tps[tp] != nil, a.keys[tp] != "", want)
				}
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

func TestImportWithoutSuccessIsAnError(t *testing.T) {
	a := newASA(t)
	a.addTP("certpush-20270210-11111111", true, "")
	a.quietImport = true
	err := dev(t, a, nil).Install(context.Background(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "did not report success") {
		t.Fatalf("an import that printed no success must fail, got %v", err)
	}
	if a.sent("ssl trust-point") || a.sent("no crypto ca trustpoint "+newTP) || a.saves != 0 || a.tps[newTP] == nil || !a.tps[newTP].cert {
		t.Fatal("bound, saved, or deleted after an import that didn't report success")
	}
}

func TestImportError(t *testing.T) {
	a := newASA(t)
	a.addTP("certpush-20270210-11111111", true, "")
	a.importErr = "ERROR: fake: PKCS12 unreadable"
	err := dev(t, a, nil).Install(context.Background(), certificate(t))
	var refusal interface{ DeviceRefused() }
	if !errors.As(err, &refusal) || !errors.Is(err, ciscocli.ErrCLI) || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "ciscoasa: import PKCS #12: device reported an error") || strings.Contains(err.Error(), "fake: PKCS12 unreadable") {
		t.Fatalf("got %v", err)
	}
	if a.pastePass == "" {
		t.Fatal("missing synthetic passphrase")
	}
	assertNoASAErrorText(t, err, a.pastePass)
	assertNoASAErrorText(t, err, "fake: PKCS12 unreadable")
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

// refuseBind makes the fake turn down the ssl trust-point lines for which
// refuse is true.
func refuseBind(a *asa, refuse func(line string) bool) {
	orig := a.srv.OnLine
	a.srv.OnLine = func(l string) string {
		if refuse(l) {
			a.srv.Prompt = "asa(config)# "
			return "ERROR: fake: interface refused"
		}
		return orig(l)
	}
}

func TestLaterInterfaceRefusedPutsEarlierBack(t *testing.T) {
	a := newASA(t)
	const old = "certpush-20270210-11111111"
	a.addTP(old, true, "outside")
	refuseBind(a, func(l string) bool { return l == "ssl trust-point "+newTP+" inside" })
	err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside", "management", "inside"} }).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "interfaces outside, management, inside are on their previous ssl trust-point entry again") {
		t.Fatalf("want an error that says the three attempted interfaces were read back as before, got %v", err)
	}
	if a.ssl["outside"] != old {
		t.Fatalf("outside must use %s again: %v", old, a.ssl)
	}
	if _, ok := a.ssl["management"]; ok {
		t.Fatalf("management had no entry before, so it must have none now: %v", a.ssl)
	}
	if a.saves != 0 {
		t.Fatal("saved after a refused binding")
	}
}

func TestLaterInterfaceRefusedSaysWhatStays(t *testing.T) {
	a := newASA(t)
	a.addTP("certpush-20270210-11111111", true, "outside")
	refuseBind(a, func(l string) bool {
		return l == "ssl trust-point "+newTP+" inside" || l == "ssl trust-point certpush-20270210-11111111 outside"
	})
	err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside", "management", "inside"} }).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "interfaces outside could not be put back and now use the new trustpoint "+newTP) ||
		strings.Contains(err.Error(), "outside, management") {
		t.Fatalf("want an error that names outside as still on the new trustpoint, got %v", err)
	}
	if a.ssl["outside"] != newTP {
		t.Fatalf("the fake should have kept outside on the new trustpoint: %v", a.ssl)
	}
	if _, ok := a.ssl["management"]; ok || a.saves != 0 {
		t.Fatalf("management must be put back and nothing saved: %v, %d saves", a.ssl, a.saves)
	}
}

// applyThenFail makes the fake take the ssl trust-point lines for which
// pick is true and then answer with an error, like a reply that went wrong
// after the device changed its configuration.
func applyThenFail(a *asa, pick func(line string) bool) {
	orig := a.srv.OnLine
	a.srv.OnLine = func(l string) string {
		out := orig(l)
		if pick(l) {
			return "ERROR: fake: the answer went wrong after the change"
		}
		return out
	}
}

// The first interface's command fails although the device took it: the
// result is read back, the interface gets its old trustpoint again, and
// nothing is saved.
func TestFirstBindingFailedAfterApplyingIsPutBack(t *testing.T) {
	a := newASA(t)
	const old = "certpush-20270210-11111111"
	a.addTP(old, true, "outside")
	applyThenFail(a, func(l string) bool { return l == "ssl trust-point "+newTP+" outside" })
	err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside", "inside"} }).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "interfaces outside are on their previous ssl trust-point entry again") {
		t.Fatalf("got %v", err)
	}
	if a.ssl["outside"] != old || a.saves != 0 {
		t.Fatalf("outside must use %s again and nothing be saved: %v, %d saves", old, a.ssl, a.saves)
	}
	if _, ok := a.ssl["inside"]; ok {
		t.Fatalf("inside was never tried: %v", a.ssl)
	}
}

// The same for the fallback entry, used when no interface is configured.
func TestFallbackBindingFailedAfterApplyingIsPutBack(t *testing.T) {
	a := newASA(t)
	const old = "certpush-20270210-11111111"
	a.addTP(old, true, "")
	applyThenFail(a, func(l string) bool { return l == "ssl trust-point "+newTP })
	err := dev(t, a, nil).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "the fallback (no interface) are on their previous ssl trust-point entry again") {
		t.Fatalf("got %v", err)
	}
	if a.ssl[""] != old || a.saves != 0 {
		t.Fatalf("the fallback must use %s again and nothing be saved: %v, %d saves", old, a.ssl, a.saves)
	}
}

func TestRollbackKeepsSeparateVPNBinding(t *testing.T) {
	a := newASA(t)
	a.addTP("previous-interface", true, "outside")
	a.addTP("previous-vpn", true, "outside vpnlb-ip")
	a.addTP("previous-domain", true, "domain fw.example.com")
	refuseBind(a, func(l string) bool { return l == "ssl trust-point "+newTP+" inside" })
	err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside", "inside"} }).Install(context.Background(), certificate(t))
	if err == nil {
		t.Fatal("the refused binding must fail")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if got := a.ssl["outside"]; got != "previous-interface" {
		t.Fatalf("the plain binding was not restored: %q", got)
	}
	if a.ssl["outside vpnlb-ip"] != "previous-vpn" || a.ssl["domain fw.example.com"] != "previous-domain" {
		t.Fatalf("rollback changed a separate binding: %v", a.ssl)
	}
	if a.saves != 0 {
		t.Fatal("saved despite the refusal")
	}
}

// Cisco documents the full serial in the identity record, separately from
// the CA record: https://www.cisco.com/c/en/us/support/docs/security/vpn-client-tools/220282-install-and-renew-certificates-on-asa-ma.html
func TestExistingTrustpointFullSerial(t *testing.T) {
	for _, tc := range []struct {
		name, serial string
		mismatch     bool
	}{
		{"same serial with leading zero and mixed case", "04abCDef012345", false},
		{"different serial with same trustpoint suffix", "07abCDef012345", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			a.addTP(newTP, true, "")
			orig := a.srv.OnLine
			a.srv.OnLine = func(l string) string {
				out := orig(l)
				if l == "show crypto ca certificates "+newTP {
					return "CA Certificate\n  Certificate Serial Number: 04abcdef012345\n\nCertificate\n  Certificate Serial Number: " + tc.serial
				}
				return out
			}
			err := dev(t, a, nil).Install(t.Context(), certificate(t))
			if tc.mismatch {
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "different certificate serial") {
					t.Fatalf("want refusal to reuse a different certificate, got %v", err)
				}
				if a.sent("configure terminal") || a.saves != 0 {
					t.Fatal("a different certificate reached configuration mode or was saved")
				}
				return
			}
			if err != nil || a.sent("crypto ca import") || a.saves != 1 {
				t.Fatalf("the same certificate should save without another import: %v", err)
			}
		})
	}
}

func assertNoASAErrorText(t *testing.T, err error, private string) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), private) || strings.Contains(devmsg.Safe(err), private) {
		t.Fatal("remote content exposed through error tree")
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertNoASAErrorText(t, child, private)
		}
	case interface{ Unwrap() error }:
		assertNoASAErrorText(t, e.Unwrap(), private)
	}
}

func TestASALostRepliesAtNamedCommands(t *testing.T) {
	const old = "certpush-20270210-11111111"
	for _, tc := range []struct {
		name, command         string
		prefix, unknown, save bool
	}{
		{"initial pager", "terminal pager 0", false, false, false},
		{"initial config", "show running-config", false, false, false},
		{"create trustpoint", "crypto ca trustpoint " + newTP, false, true, false},
		{"exit trustpoint mode", "exit", false, true, false},
		{"paste instruction", "crypto ca import ", true, true, false},
		{"import payload receipt", "quit", false, true, false},
		{"import identity readback", "show crypto ca certificates " + newTP, false, true, false},
		{"bind fallback", "ssl trust-point " + newTP, false, true, false},
		{"binding readback", "show running-config ssl", false, true, false},
		{"save reply", "write memory", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			a.addTP(old, true, "")
			base := a.srv.OnLine
			var hits atomic.Int32
			a.srv.OnLine = func(line string) string {
				out := base(line)
				if line == tc.command || tc.prefix && strings.HasPrefix(line, tc.command) {
					hits.Add(1)
					return "\x00close"
				}
				return out
			}
			err := dev(t, a, nil).Install(t.Context(), certificate(t))
			if err == nil || hits.Load() != 1 || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("wrong outcome (want unknown=%v): %v, hits %d", tc.unknown, err, hits.Load())
			}
			if a.sent("no crypto ca trustpoint "+newTP) || a.sent("no crypto ca trustpoint "+old) || a.sent("crypto key zeroize") {
				t.Fatal("retired identity after lost reply")
			}
			if tc.command != "write memory" && a.sent("write memory") {
				t.Fatal("saved after loss")
			}
			if tc.command == "quit" || tc.prefix {
				if a.sent("end") || a.sent("ssl trust-point ") {
					t.Fatal("a lost import was followed by mode or bind commands")
				}
			}
			wantSaves := 0
			if tc.save {
				wantSaves = 1
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.saves != wantSaves || a.tps[old] == nil || a.keys[old] == "" {
				t.Fatal("replayed save or lost previous certificate")
			}
		})
	}
}

func TestASACancellationAtNamedCommands(t *testing.T) {
	const old = "certpush-20270210-11111111"
	for _, tc := range []struct {
		command         string
		prefix, unknown bool
	}{
		{"show running-config", false, false}, {"crypto ca trustpoint " + newTP, false, true}, {"exit", false, true}, {"crypto ca import ", true, true}, {"quit", false, true}, {"ssl trust-point " + newTP, false, true}, {"write memory", false, true},
	} {
		t.Run(tc.command, func(t *testing.T) {
			a := newASA(t)
			a.addTP(old, true, "")
			base := a.srv.OnLine
			reached := make(chan struct{})
			release := make(chan struct{})
			defer close(release)
			var held atomic.Bool
			a.srv.OnLine = func(l string) string {
				if (l == tc.command || tc.prefix && strings.HasPrefix(l, tc.command)) && held.CompareAndSwap(false, true) {
					close(reached)
					<-release
					return ""
				}
				return base(l)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			done := make(chan error, 1)
			d, c := dev(t, a, nil), certificate(t)
			go func() { done <- d.Install(ctx, c) }()
			select {
			case <-reached:
				cancel()
			case err := <-done:
				t.Fatalf("didn't reach command: %v", err)
			case <-ctx.Done():
				t.Fatal("command not reached")
			}
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
					t.Fatalf("wrong cancellation disposition (want unknown=%v): %v", tc.unknown, err)
				}
			case <-time.After(8 * time.Second):
				t.Fatal("cancellation did not return")
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.saves != 0 || a.tps[old] == nil || a.keys[old] == "" {
				t.Fatal("saved or retired old material after cancellation")
			}
		})
	}
}

func TestASARefusalCleanupRequiresEmptyOwnTrustpoint(t *testing.T) {
	const old = "certpush-20270210-11111111"
	const private = "fixture-opaque-private"
	for _, tc := range []struct {
		name, readBack                       string
		apply, preexisting, unknown, removed bool
	}{
		{"confirmed empty", "", false, false, false, true},
		{"applied then refused", "", true, false, true, false},
		{"unreadable identity", "\x00close", false, false, true, false},
		{"CA-only identity", "CA Certificate\n" + private, false, false, true, false},
		{"preexisting empty", "", false, true, false, false},
		{"preexisting applied then refused", "", true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			a.addTP(old, true, "")
			if tc.preexisting {
				a.addTP(newTP, false)
			}
			base := a.srv.OnLine
			var refused atomic.Bool
			a.srv.OnLine = func(l string) string {
				if l == "quit" {
					if tc.apply {
						_ = base(l)
					} else {
						a.mu.Lock()
						a.mode = "config"
						a.srv.Prompt = a.prompt()
						a.mu.Unlock()
					}
					refused.Store(true)
					return "ERROR: " + private
				}
				if refused.Load() && l == "show crypto ca certificates "+newTP && tc.readBack != "" {
					return tc.readBack
				}
				return base(l)
			}
			err := dev(t, a, nil).Install(t.Context(), certificate(t))
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || !errors.Is(err, ciscocli.ErrCLI) {
				t.Fatalf("want unknown=%v with the CLI cause: %v", tc.unknown, err)
			}
			if tc.unknown {
				if safe := devmsg.Safe(err); !strings.Contains(safe, "publication outcome unknown") || strings.Contains(safe, "device refused") {
					t.Fatal("secondary refusal overrode unconfirmed install")
				}
			} else {
				var refusal interface{ DeviceRefused() }
				if !errors.As(err, &refusal) {
					t.Fatal("verified empty trustpoint lost definite refusal")
				}
			}
			assertNoASAErrorText(t, err, private)
			if a.sent("no crypto ca trustpoint "+newTP) != tc.removed || a.sent("ssl trust-point ") || a.sent("write memory") {
				t.Fatal("wrong cleanup or continued install")
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if (a.tps[newTP] == nil) != tc.removed || a.tps[old] == nil || a.keys[old] == "" {
				t.Fatal("wrong retained identity state")
			}
		})
	}
}

func TestASARollbackInterruptedPreservesUnknown(t *testing.T) {
	const old = "certpush-20270210-11111111"
	const private = "fixture-private-refusal"
	for _, tc := range []string{"restore old", "read rollback", "drop new"} {
		t.Run(tc, func(t *testing.T) {
			a := newASA(t)
			a.addTP(old, true, "outside")
			base := a.srv.OnLine
			var refused, dropped atomic.Bool
			a.srv.OnLine = func(l string) string {
				if l == "ssl trust-point "+newTP+" inside" {
					refused.Store(true)
					return "ERROR: " + private
				}
				out := base(l)
				if refused.Load() && ((tc == "restore old" && l == "ssl trust-point "+old+" outside") || (tc == "read rollback" && l == "show running-config ssl") || (tc == "drop new" && l == "no ssl trust-point "+newTP+" management")) && dropped.CompareAndSwap(false, true) {
					return "\x00close"
				}
				return out
			}
			err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside", "management", "inside"} }).Install(t.Context(), certificate(t))
			if !dropped.Load() || !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, ciscocli.ErrCLI) {
				t.Fatalf("lost primary/secondary disposition: %v", err)
			}
			if safe := devmsg.Safe(err); !strings.Contains(safe, "publication outcome unknown") || strings.Contains(safe, "device refused") {
				t.Fatal("secondary refusal overrode interrupted rollback")
			}
			assertNoASAErrorText(t, err, private)
			if a.sent("write memory") || a.sent("no crypto ca trustpoint "+old) {
				t.Fatal("save or retirement after interrupted rollback")
			}
		})
	}
}

func TestASARollbackDoesNotDropNewWhenOldMissingDespiteExtraEntry(t *testing.T) {
	a := newASA(t)
	const old = "certpush-20270210-11111111"
	a.addTP(old, true, "outside")
	base := a.srv.OnLine
	a.srv.OnLine = func(l string) string {
		if l == "ssl trust-point "+newTP+" inside" {
			return "ERROR: synthetic refusal"
		}
		if l == "ssl trust-point "+old+" outside" {
			a.mu.Lock()
			a.addRSA("foreign", "outside")
			a.mu.Unlock()
			return "ERROR: synthetic restore refusal"
		}
		return base(l)
	}
	err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside", "inside"} }).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || a.sent("no ssl trust-point "+newTP+" outside") || a.saves != 0 {
		t.Fatalf("dropped new despite missing old: %v", err)
	}
	var refusal interface{ DeviceRefused() }
	if errors.As(err, &refusal) {
		t.Fatalf("partial authoritative state reported as whole-operation refusal: %v", err)
	}
	if a.ssl["outside"] != newTP || a.sslRSA["outside"] != "foreign" {
		t.Fatal("unproven binding removed")
	}
}

func TestASAPostBindOpaqueReadbackStopsWithoutRollback(t *testing.T) {
	a := newASA(t)
	const old = "certpush-20270210-11111111"
	a.addTP(old, true, "")
	base := a.srv.OnLine
	a.srv.OnLine = func(l string) string {
		if l == "show running-config ssl" {
			return "fixture-private-opaque-response"
		}
		return base(l)
	}
	err := dev(t, a, nil).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || a.sent("no ssl trust-point "+newTP) || a.sent("write memory") {
		t.Fatalf("opaque binding treated as authoritative: %v", err)
	}
	assertNoASAErrorText(t, err, "fixture-private-opaque-response")
}

func TestASASaveExplicitRefusal(t *testing.T) {
	const old = "certpush-20270210-11111111"
	for _, tc := range []struct {
		name, reply                      string
		existing, bound, oldRSA, applied bool
	}{
		{name: "new import and binding", reply: "ERROR: fixture-private-save"},
		{name: "reuse identity and bind", reply: "ERROR: fixture-private-save", existing: true},
		{name: "reuse current binding", reply: "ERROR: fixture-private-save", existing: true, bound: true},
		{name: "after old key type unbound", reply: "ERROR: fixture-private-save", oldRSA: true},
		{name: "contradictory complete receipt after save", reply: "[OK]\nERROR: fixture-private-save", applied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			if tc.oldRSA {
				a.addRSA(old, "")
			} else {
				a.addTP(old, true, "")
			}
			if tc.existing {
				a.addTP(newTP, true)
				if tc.bound {
					a.ssl[""] = newTP
				}
			}
			base := a.srv.OnLine
			var hits atomic.Int32
			a.srv.OnLine = func(l string) string {
				if l == "write memory" {
					hits.Add(1)
					if tc.applied {
						_ = base(l)
					}
					return tc.reply
				}
				return base(l)
			}
			err := dev(t, a, nil).Install(t.Context(), certificate(t))
			var refusal interface{ DeviceRefused() }
			if errors.As(err, &refusal) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, ciscocli.ErrCLI) || hits.Load() != 1 {
				t.Fatalf("partial installation must be unconfirmed with the save cause: %v", err)
			}
			if !strings.Contains(err.Error(), "write memory") || !strings.Contains(devmsg.Safe(err), "write memory") {
				t.Fatal("save operation lost from diagnostic")
			}
			assertNoASAErrorText(t, err, "fixture-private-save")
			cmds := a.cmds()
			if len(cmds) == 0 || cmds[len(cmds)-1] != "write memory" ||
				a.sent("no crypto ca trustpoint ") || a.sent("crypto key zeroize ") {
				t.Fatal("commands followed the failed save or retired certificate material")
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.ssl[""] != newTP || a.tps[newTP] == nil || a.keys[newTP] == "" || a.tps[old] == nil || a.keys[old] == "" ||
				(tc.oldRSA && a.sslRSA[""] != "") || (tc.applied && a.saves != 1) || (!tc.applied && a.saves != 0) {
				t.Fatal("test did not retain the applied running binding and both identities")
			}
		})
	}
}

func TestASAImportedSerialMismatchOutcomeUnknown(t *testing.T) {
	a := newASA(t)
	const old = "certpush-20270210-11111111"
	a.addTP(old, true, "")
	base := a.srv.OnLine
	var reads atomic.Int32
	a.srv.OnLine = func(l string) string {
		out := base(l)
		if l == "show crypto ca certificates "+newTP {
			reads.Add(1)
			// A different full serial with the same shortened name suffix.
			return "Certificate\n  Certificate Serial Number: 07abcdef012345\n  Associated Trustpoints: " + newTP
		}
		return out
	}
	err := dev(t, a, nil).Install(t.Context(), certificate(t))
	var refusal interface{ DeviceRefused() }
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refusal) || reads.Load() != 1 ||
		!strings.Contains(err.Error(), "different certificate serial") || !strings.Contains(devmsg.Safe(err), "different certificate serial") {
		t.Fatalf("acknowledged import mismatch must be unconfirmed: %v", err)
	}
	assertNoASAErrorText(t, err, "07abcdef012345")
	if a.sent("ssl trust-point "+newTP) || a.sent("write memory") || a.sent("no crypto ca trustpoint ") || a.sent("crypto key zeroize ") {
		t.Fatal("unexpected binding, save or retirement after mismatched imported identity")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.imported) != 1 || a.tps[newTP] == nil || !a.tps[newTP].cert || a.keys[newTP] == "" || a.tps[old] == nil || a.keys[old] == "" || a.ssl[""] != old {
		t.Fatal("test did not establish a partial installation with prior binding retained")
	}
}

func TestASAImportTimeoutPreservesCause(t *testing.T) {
	a := newASA(t)
	a.addTP("old", true, "")
	base := a.srv.OnLine
	a.srv.OnLine = func(l string) string {
		if l == "quit" {
			time.Sleep(2 * time.Second)
		}
		return base(l)
	}
	err := dev(t, a, func(c *Config) { c.Timeout = 300 * time.Millisecond }).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) || a.sent("end") || a.sent("no crypto ca trustpoint ") || a.sent("ssl trust-point ") {
		t.Fatalf("wrong lost timeout disposition: %v", err)
	}
}

func TestASARollbackEntryComparisonRejectsDuplicateInsteadOfMissing(t *testing.T) {
	if same([]string{"a", "a"}, []string{"a", "b"}) || containsAll([]string{"a", "new"}, []string{"a", "a"}) {
		t.Fatal("duplicate or missing entry falsely confirmed restoration")
	}
	if !same([]string{"a", "b"}, []string{"b", "a"}) || !containsAll([]string{"a", "b", "new"}, []string{"a", "b"}) {
		t.Fatal("valid restore not recognized")
	}
}

func TestASARefusalCleanupDeleteReplyLost(t *testing.T) {
	a := newASA(t)
	a.addTP("old", true, "")
	a.importErr = "ERROR: fixture-private-refusal"
	base := a.srv.OnLine
	var deletes atomic.Int32
	a.srv.OnLine = func(l string) string {
		out := base(l)
		if l == "no crypto ca trustpoint "+newTP+" noconfirm" {
			deletes.Add(1)
			return "\x00close"
		}
		return out
	}
	err := dev(t, a, nil).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, ciscocli.ErrCLI) || deletes.Load() != 1 || a.sent("ssl trust-point ") || a.sent("write memory") {
		t.Fatalf("uncertain cleanup treated as definite: %v", err)
	}
	assertNoASAErrorText(t, err, "fixture-private-refusal")
}

func TestASALostUnbindReplyNoRollback(t *testing.T) {
	a := newASA(t)
	const old = "certpush-20270210-11111111"
	a.addRSA(old, "outside")
	base := a.srv.OnLine
	var unbinds atomic.Int32
	a.srv.OnLine = func(l string) string {
		out := base(l)
		if l == "no ssl trust-point "+old+" outside" {
			unbinds.Add(1)
			return "\x00close"
		}
		return out
	}
	err := dev(t, a, func(c *Config) { c.Interfaces = []string{"outside"} }).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || unbinds.Load() != 1 || a.sent("ssl trust-point "+old+" outside") || a.sent("write memory") || a.sent("no crypto ca trustpoint "+old) {
		t.Fatalf("lost unbind triggered follow-on writes: %v", err)
	}
}

func TestASAUnreadablePreflightCannotCreateOrOverwriteTrustpoint(t *testing.T) {
	for _, tc := range []struct{ name, command, reply string }{
		{"opaque configuration", "show running-config", "fixture-private-config"},
		{"echo-only configuration", "show running-config", ""},
		{"opaque existing identity", "show crypto ca certificates " + newTP, "fixture-private-certificate"},
		{"CA-only existing identity", "show crypto ca certificates " + newTP, "CA Certificate\nfixture-private-certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			a.addTP(newTP, false)
			base := a.srv.OnLine
			a.srv.OnLine = func(l string) string {
				if l == tc.command {
					return tc.reply
				}
				return base(l)
			}
			err := dev(t, a, nil).Install(t.Context(), certificate(t))
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || a.sent("configure terminal") || a.sent("crypto ca import ") || a.sent("no crypto ca trustpoint ") || a.saves != 0 {
				t.Fatalf("mutated after unreadable preflight: %v", err)
			}
			assertNoASAErrorText(t, err, "fixture-private-")
		})
	}
}

func TestASASSLReadbackRejectsMalformedSeparateBinding(t *testing.T) {
	for _, s := range []string{"ssl trust-point old outside domain", "ssl trust-point old domain", "ssl trust-point old vpnlb-ip", "ssl trust-point old outside vpnlb-ip extra", "ssl trust-point old outside unknown"} {
		if _, valid := sslEntriesChecked(s); valid {
			t.Errorf("malformed trust-point line accepted: %q", s)
		}
	}
	cfg := "ssl trust-point old\nssl trust-point old outside\nssl trust-point previous domain fw.example.com\nssl trust-point previous outside vpnlb-ip"
	entries, valid := sslEntriesChecked(cfg)
	if !valid || len(entries) != 2 || !contains(entries["outside"], "ssl trust-point old outside") {
		t.Fatal("documented separate bindings not preserved")
	}
}

func TestASAUnexpectedModeDoesNotAdvanceMutation(t *testing.T) {
	for _, tc := range []struct {
		command, prompt string
		unknown         bool
	}{
		{"configure terminal", "asa# ", false},
		{"crypto ca trustpoint " + newTP, "asa(config)# ", true},
		{"exit", "asa(config-ca-trustpoint)# ", true},
	} {
		t.Run(tc.command, func(t *testing.T) {
			a := newASA(t)
			a.addTP("old", true, "")
			base := a.srv.OnLine
			a.srv.OnLine = func(l string) string {
				out := base(l)
				if l == tc.command {
					a.srv.Prompt = tc.prompt
				}
				return out
			}
			err := dev(t, a, nil).Install(t.Context(), certificate(t))
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || a.sent("crypto ca import ") || a.sent("no crypto ca trustpoint ") || a.sent("write memory") {
				t.Fatalf("unexpected mode advanced install: %v", err)
			}
		})
	}
}

func TestASACreateRefusalWrongModeAndIdentityReadMode(t *testing.T) {
	for _, tc := range []struct {
		name, command, prompt     string
		refuse, existing, unknown bool
	}{
		{"create refusal wrong mode", "crypto ca trustpoint " + newTP, "asa# ", true, false, true},
		{"imported identity wrong mode", "show crypto ca certificates " + newTP, "asa(config)# ", false, false, true},
		{"existing identity wrong mode", "show crypto ca certificates " + newTP, "asa(config)# ", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			a.addTP("old", true, "")
			if tc.existing {
				a.addTP(newTP, false)
			}
			base := a.srv.OnLine
			a.srv.OnLine = func(l string) string {
				if l == tc.command && tc.refuse {
					a.srv.Prompt = tc.prompt
					return "ERROR: fixture-refusal"
				}
				out := base(l)
				if l == tc.command {
					a.srv.Prompt = tc.prompt
				}
				return out
			}
			err := dev(t, a, nil).Install(t.Context(), certificate(t))
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || a.sent("ssl trust-point ") || a.sent("no crypto ca trustpoint ") || a.sent("write memory") {
				t.Fatalf("wrong mode was accepted: %v", err)
			}
		})
	}
}
