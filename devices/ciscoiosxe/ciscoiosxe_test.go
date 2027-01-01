package ciscoiosxe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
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
	"github.com/dalali/certpush/internal/testcert"
)

// iosxe is a fake IOS XE CLI built from Cisco's documented output:
//
//   - Configure CA-signed certificates with IOS XE (document 220422, 17.11.1a):
//     a file import asks for the source file name, asks [yes/no] before it
//     replaces keys of the same name, and reports success. The fake keeps
//     only the short parts certpush reads (a [yes/no] question, a prompt
//     ending in "quit" on a line by itself, "[OK]") and words the rest
//     itself.
//   - Install web admin certificates on Catalyst 9300 (document 223258,
//     17.12.4): "show ip http server secure status" prints "HTTP secure
//     server status: Enabled" and "HTTP secure server trustpoint: <tp>".
type iosxe struct {
	mu        sync.Mutex
	srv       *sshxtest.Server
	mode      string // "exec", "config", "paste", "question"
	answer    func(yes bool) string
	tps       map[string]*tp
	keys      map[string]string
	order     []string
	secureTP  string
	enabled   bool
	restarts  int
	saves     int
	paste     []string
	pasteTP   string
	pastePass string
	imported  [][]*pem.Block
	// noTerminal rejects "pkcs12 terminal", like a release without it.
	noTerminal bool
}

type tp struct {
	cert  bool
	key   string
	chain string // chain-validation continue <chain>
}

func newIOS(t *testing.T) *iosxe {
	x := &iosxe{srv: sshxtest.Start(t), mode: "exec", tps: map[string]*tp{}, keys: map[string]string{}, enabled: true}
	x.srv.Prompt = "sw1# "
	x.srv.OnLine = x.line
	return x
}

func (x *iosxe) addTP(name string, cert bool) *tp {
	t := &tp{cert: cert, key: name}
	x.tps[name] = t
	x.order = append(x.order, name)
	x.keys[name] = "rsa"
	return t
}

func (x *iosxe) prompt() string {
	switch x.mode {
	case "config":
		return "sw1(config)# "
	case "paste", "question":
		return ""
	}
	return "sw1# "
}

func (x *iosxe) ask(q string, then func(yes bool) string) string {
	x.mode, x.answer = "question", then
	return q
}

func (x *iosxe) line(l string) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	prev := x.mode
	out := x.handle(l)
	if x.mode == "" {
		x.mode = prev
	}
	x.srv.Prompt = x.prompt()
	return out
}

func (x *iosxe) handle(l string) string {
	switch x.mode {
	case "paste":
		if l != "quit" && l != "" {
			x.paste = append(x.paste, l)
			return ""
		}
		x.mode = "config"
		der, err := base64.StdEncoding.DecodeString(strings.Join(x.paste, ""))
		if err != nil {
			return "% Error: fake: bad base64"
		}
		return x.importDER(der)
	case "question":
		f := x.answer
		x.mode = "config"
		return f(l == "yes")
	}
	f := strings.Fields(l)
	switch {
	case l == "terminal length 0":
		return ""
	case l == "show ip http server secure status":
		st := "Disabled"
		if x.enabled {
			st = "Enabled"
		}
		return "HTTP secure server status: " + st + "\nHTTP secure server port: 443\n" +
			"HTTP secure server trustpoint: " + x.secureTP
	case l == "show running-config":
		return x.running()
	case strings.HasPrefix(l, "show crypto pki certificates "):
		if t := x.tps[f[4]]; t != nil && t.cert {
			return "Certificate\n  Associated Trustpoints: " + f[4] +
				"\n\nCA Certificate\n  Associated Trustpoints: " + f[4]
		}
		return ""
	case strings.HasPrefix(l, "show crypto key mypubkey "):
		var b strings.Builder
		for _, k := range sortedKeys(x.keys) {
			if x.keys[k] == f[4] {
				fmt.Fprintf(&b, "Key name: %s\nKey type: %s\n\n", k, strings.ToUpper(f[4]))
			}
		}
		return b.String()
	case l == "write memory":
		x.saves++
		return "fake: saving\n[OK]"
	case l == "configure terminal":
		x.mode = "config"
		return "(fake device: config mode)"
	case l == "end":
		x.mode = "exec"
		return ""
	case strings.HasPrefix(l, "delete /force "):
		x.srv.Files[f[2]] = nil
		delete(x.srv.Files, f[2])
		return ""
	}
	if x.mode != "config" {
		return "                  ^\n% Invalid input: fake: unknown command"
	}
	switch {
	case len(f) == 7 && strings.HasPrefix(l, "crypto pki import ") && f[4] == "pkcs12" && f[5] == "terminal" && f[6] != "":
		return "% Incomplete: fake: command cut short"
	case len(f) == 8 && strings.HasPrefix(l, "crypto pki import ") && f[4] == "pkcs12" && f[5] == "terminal" && f[6] == "password":
		if x.noTerminal {
			return "                                      ^\n% Invalid input: fake: unknown command"
		}
		x.mode, x.paste, x.pasteTP, x.pastePass = "paste", nil, f[3], f[7]
		return "% fake: paste, then \"quit\" on a line by itself:"
	case len(f) == 7 && strings.HasPrefix(l, "crypto pki import ") && f[4] == "pkcs12" && f[5] != "terminal" && f[6] != "":
		return "% Incomplete: fake: command cut short"
	case len(f) == 8 && strings.HasPrefix(l, "crypto pki import ") && f[4] == "pkcs12" && f[6] == "password":
		x.pasteTP, x.pastePass = f[3], f[7]
		file := f[5]
		base := file[strings.Index(file, ":")+1:]
		return x.ask("% (fake device: importing)\nSource file ["+base+"]?", func(bool) string {
			der, ok := x.srv.File(file)
			if !ok {
				return "%Error: fake: cannot open " + file
			}
			return fmt.Sprintf("(fake device: read %s, %d bytes)\n", file, len(der)) + x.importDER(der)
		})
	case len(f) == 3 && f[0] == "ip" && f[1] == "http" && f[2] == "secure-server":
		if !x.enabled {
			x.restarts++
		}
		x.enabled = true
		return ""
	case l == "no ip http secure-server":
		x.enabled = false
		return ""
	case len(f) == 4 && strings.HasPrefix(l, "ip http secure-trustpoint "):
		if x.tps[f[3]] == nil {
			return "% fake: no trustpoint " + f[3]
		}
		x.secureTP = f[3]
		return ""
	case len(f) == 5 && strings.HasPrefix(l, "no crypto pki trustpoint "):
		name := f[4]
		return x.ask("% (fake device: remove trustpoint?) [yes/no]: ", func(yes bool) string {
			if yes {
				delete(x.tps, name)
			}
			return ""
		})
	case len(f) == 5 && strings.HasPrefix(l, "crypto key zeroize "):
		name, typ := f[4], f[3]
		if x.keys[name] != typ {
			return "% fake: no " + typ + " key pair " + name
		}
		return x.ask("% (fake device: remove keys "+name+"?) [yes/no]: ", func(yes bool) string {
			if yes {
				delete(x.keys, name)
			}
			return ""
		})
	}
	return "                  ^\n% Invalid input: fake: unknown command"
}

func (x *iosxe) importDER(der []byte) string {
	blocks, err := pkcs12.ToPEM(der, x.pastePass)
	if err != nil {
		return "% Error: fake: PKCS12 refused"
	}
	done := func() string {
		x.imported = append(x.imported, blocks)
		t := x.tps[x.pasteTP]
		if t == nil {
			t = &tp{}
			x.tps[x.pasteTP] = t
			x.order = append(x.order, x.pasteTP)
		}
		t.cert, t.key = true, x.pasteTP
		x.keys[x.pasteTP] = "ec"
		return "(fake device: imported)"
	}
	if _, ok := x.keys[x.pasteTP]; ok {
		return x.ask("% (fake device: replace keys "+x.pasteTP+"?) [yes/no]: ", func(yes bool) string {
			if !yes {
				return "% fake: PKCS12 refused"
			}
			return done()
		})
	}
	return done()
}

func (x *iosxe) running() string {
	var b strings.Builder
	b.WriteString("fake: config follows\n!\nversion 17.12\nhostname sw1\n!\n")
	for _, n := range x.order {
		t := x.tps[n]
		if t == nil {
			continue
		}
		fmt.Fprintf(&b, "crypto pki trustpoint %s\n enrollment pkcs12\n revocation-check none\n", n)
		if t.key != "" {
			fmt.Fprintf(&b, " rsakeypair %s\n", t.key)
		}
		if t.chain != "" {
			fmt.Fprintf(&b, " chain-validation continue %s\n", t.chain)
		}
		b.WriteString("!\n")
	}
	for _, n := range x.order {
		if t := x.tps[n]; t != nil && t.cert {
			fmt.Fprintf(&b, "crypto pki certificate chain %s\n certificate 04ABCD\n  308203C5 308202AD A0030201\n  \tquit\n", n)
		}
	}
	b.WriteString("!\nip http server\nip http authentication local\n")
	if x.enabled {
		b.WriteString("ip http secure-server\n")
	}
	if x.secureTP != "" {
		b.WriteString("ip http secure-trustpoint " + x.secureTP + "\n")
	}
	b.WriteString("!\nend")
	return b.String()
}

func sortedKeys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (x *iosxe) sent(prefix string) bool {
	for _, l := range x.srv.Lines() {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

func certificate(t *testing.T) certpush.Certificate {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "Test E5"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	ca, _ = x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: new(big.Int).SetBytes([]byte{0x04, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45}),
		Subject: pkix.Name{CommonName: "sw1.example.com"}, DNSNames: []string{"sw1.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Date(2027, 5, 11, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return certpush.Certificate{
		CertPEM: append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}),
	}
}

const newTP = "certpush-20270511-EF012345"

func dev(t *testing.T, x *iosxe, mod func(*Config)) *Device {
	t.Helper()
	c := Config{SSH: sshx.Config{Host: x.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}, HTTPSAddr: "127.0.0.1:0", Timeout: 10 * time.Second, probeTimeout: 50 * time.Millisecond}
	if mod != nil {
		mod(&c)
	}
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// serveIOSFixture serves only a synthetic certificate on a loopback listener.
func serveIOSFixture(t *testing.T, cert certpush.Certificate, onHello func(*tls.ClientHelloInfo)) string {
	t.Helper()
	pair, err := tls.X509KeyPair(cert.FullChain(), cert.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if onHello != nil {
			onHello(h)
		}
		return &pair, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.NotFoundHandler(), ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String()
}

func devServing(t *testing.T, x *iosxe, cert certpush.Certificate) *Device {
	t.Helper()
	addr := serveIOSFixture(t, cert, nil)
	return dev(t, x, func(c *Config) {
		c.HTTPSAddr, c.probeTimeout = addr, 10*time.Second
	})
}

func TestFirstInstallTerminal(t *testing.T) {
	x := newIOS(t)
	x.addTP("TP-self-signed-1234567", true)
	old := x.addTP("certpush-20270210-11111111", true)
	old.chain = "certpush-20270210-11111111-rrr1" // CA trustpoint a 9800 import adds
	x.addTP("certpush-20270210-11111111-rrr1", false).key = ""
	delete(x.keys, "certpush-20270210-11111111-rrr1")
	x.secureTP = "certpush-20270210-11111111"
	cert := certificate(t)
	if err := devServing(t, x, cert).Install(context.Background(), cert); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(x.srv.Lines(), "\n"))
	}
	if x.secureTP != newTP || !x.enabled || x.restarts != 1 {
		t.Fatalf("trustpoint %s enabled %v restarts %d", x.secureTP, x.enabled, x.restarts)
	}
	if len(x.imported) != 1 || len(x.imported[0]) != 3 {
		t.Fatalf("imported %v", x.imported)
	}
	for _, n := range []string{"certpush-20270210-11111111", "certpush-20270210-11111111-rrr1"} {
		if x.tps[n] != nil {
			t.Errorf("%s not removed", n)
		}
	}
	if x.keys["certpush-20270210-11111111"] != "" {
		t.Error("old key pair kept")
	}
	if x.tps["TP-self-signed-1234567"] == nil || x.keys["TP-self-signed-1234567"] == "" {
		t.Error("removed what certpush did not create")
	}
	var order []string
	for _, l := range x.srv.Lines() {
		switch {
		case strings.HasPrefix(l, "ip http secure-trustpoint"):
			order = append(order, "bind")
		case l == "write memory":
			order = append(order, "save")
		case strings.HasPrefix(l, "no crypto pki trustpoint"), strings.HasPrefix(l, "crypto key zeroize"):
			order = append(order, "remove")
		}
	}
	if strings.Join(order, ",") != "bind,save,remove,remove,remove,save" {
		t.Fatalf("order %v", order)
	}
}

// The CLI fixture can report a correct binding and a successful save even
// while an independent HTTPS listener still presents the old leaf.
func TestCleanupRequiresFreshHTTPSLeaf(t *testing.T) {
	const old = "certpush-20270210-11111111"
	const referenced = "certpush-20270110-22222222"
	for _, tc := range []struct {
		name    string
		stale   bool
		keepOld bool
	}{
		{name: "matching leaf"},
		{name: "stale leaf", stale: true},
		{name: "keep old", keepOld: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIOS(t)
			x.addTP(old, true)
			x.addTP(referenced, true)
			x.addTP("another-service", true).key = old
			x.tps["another-service"].chain = referenced
			x.secureTP = old
			cert := certificate(t)
			served := cert
			if tc.stale {
				leaf, key := testcert.SelfSigned("sw1.example.com")
				served = certpush.Certificate{CertPEM: leaf, KeyPEM: key}
			}
			var probes atomic.Int32
			var premature atomic.Bool
			addr := serveIOSFixture(t, served, func(h *tls.ClientHelloInfo) {
				probes.Add(1)
				x.mu.Lock()
				defer x.mu.Unlock()
				if x.saves != 1 || x.secureTP != newTP || h.ServerName != "sw1.example.com" {
					premature.Store(true)
				}
			})
			// Install is the direct path; no caller-side Verify is run.
			d := dev(t, x, func(c *Config) {
				c.HTTPSAddr, c.KeepOld = addr, tc.keepOld
				if tc.stale {
					c.probeTimeout = time.Second
				} else {
					c.probeTimeout = 10 * time.Second
				}
			})
			if err := d.Install(t.Context(), cert); err != nil {
				t.Fatal(err)
			}
			x.mu.Lock()
			defer x.mu.Unlock()
			if premature.Load() || (probes.Load() == 0) != tc.keepOld || x.secureTP != newTP {
				t.Fatal("unexpected timing, SNI or binding")
			}
			keep := tc.stale || tc.keepOld
			if (x.tps[old] != nil) != keep || x.keys[old] == "" {
				t.Fatal("old trustpoint or shared key was not preserved as required")
			}
			if x.tps[referenced] == nil || x.keys[referenced] == "" {
				t.Fatal("removed referenced trustpoint or key")
			}
			if keep && (x.sent("no crypto pki trustpoint "+old) || x.sent("crypto key zeroize ")) {
				t.Fatal("cleanup issued destructive commands without confirmation")
			}
		})
	}
}

func TestCleanupPreservesOldOnInterruptedHandshake(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "probe timeout"
		if canceled {
			name = "caller cancellation"
		}
		t.Run(name, func(t *testing.T) {
			x := newIOS(t)
			const old = "certpush-20270210-11111111"
			x.addTP(old, true)
			x.secureTP = old
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			accepted, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			go func() {
				defer close(done)
				conn, err := l.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				close(accepted)
				<-release // deliberately never complete TLS
			}()
			t.Cleanup(func() { l.Close(); close(release); <-done })
			watchdog, stop := context.WithTimeout(t.Context(), 20*time.Second)
			defer stop()
			ctx, cancel := context.WithCancel(watchdog)
			defer cancel()
			timeout := 200 * time.Millisecond
			if canceled {
				timeout = 10 * time.Second
				go func() {
					select {
					case <-accepted:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			d := dev(t, x, func(c *Config) {
				c.HTTPSAddr, c.probeTimeout = l.Addr().String(), timeout
			})
			err = d.Install(ctx, certificate(t))
			if watchdog.Err() != nil {
				t.Fatal("independent cleanup probe exceeded its own budget")
			}
			if canceled {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("expected caller cancellation, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("a saved configuration with unconfirmed cleanup: %v", err)
			}
			select {
			case <-accepted:
			default:
				t.Fatal("no independent handshake was attempted")
			}
			x.mu.Lock()
			defer x.mu.Unlock()
			if x.saves != 1 || x.secureTP != newTP || x.tps[old] == nil || x.keys[old] == "" ||
				x.sent("no crypto pki trustpoint "+old) || x.sent("crypto key zeroize ") {
				t.Fatal("interrupted confirmation retired rollback material")
			}
		})
	}
}

func TestRerunSameCertificate(t *testing.T) {
	x := newIOS(t)
	x.addTP(newTP, true)
	x.secureTP = newTP
	if err := dev(t, x, nil).Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	if x.sent("crypto pki import") {
		t.Fatal("imported again")
	}
	if x.secureTP != newTP || x.saves != 1 {
		t.Fatalf("tp %s saves %d", x.secureTP, x.saves)
	}
	// The server already serves this trustpoint: no needless restart.
	if x.sent("no ip http secure-server") {
		t.Fatal("restarted the HTTPS server on a rerun")
	}
}

func TestSCPTransfer(t *testing.T) {
	x := newIOS(t)
	// A key pair left by an earlier failed run is replaced ("yes").
	x.keys[newTP] = "rsa"
	if err := dev(t, x, func(c *Config) { c.Transfer = TransferSCP }).Install(context.Background(), certificate(t)); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(x.srv.Lines(), "\n"))
	}
	if len(x.imported) != 1 || x.secureTP != newTP {
		t.Fatalf("imported %d tp %s", len(x.imported), x.secureTP)
	}
	if _, ok := x.srv.File("bootflash:" + newTP + ".p12"); ok {
		t.Fatal("PKCS #12 file left on bootflash")
	}
	if !x.sent("delete /force bootflash:" + newTP + ".p12") {
		t.Fatal("no delete")
	}
}

func TestReapplyWithTerminalAndSCP(t *testing.T) {
	// Cisco 220422 and the crypto pki import command reference document
	// PKCS #12 import and binding the imported trustpoint for HTTPS.
	for _, transport := range []string{TransferTerminal, TransferSCP} {
		t.Run(transport, func(t *testing.T) {
			x := newIOS(t)
			const old = "certpush-20270210-11111111"
			x.addTP(old, true)
			x.secureTP = old
			cert := certificate(t)
			d := dev(t, x, func(c *Config) { c.Transfer = transport })
			if err := d.Install(context.Background(), cert); err != nil {
				t.Fatal(err)
			}
			if x.secureTP != newTP || x.restarts != 1 || len(x.imported) != 1 {
				t.Fatalf("first %s import: trustpoint %s restarts %d imports %d", transport, x.secureTP, x.restarts, len(x.imported))
			}
			before := len(x.srv.Lines())
			if err := d.Install(context.Background(), cert); err != nil {
				t.Fatal(err)
			}
			if x.secureTP != newTP || x.restarts != 1 || len(x.imported) != 1 {
				t.Fatalf("unchanged %s rerun: trustpoint %s restarts %d imports %d", transport, x.secureTP, x.restarts, len(x.imported))
			}
			for _, line := range x.srv.Lines()[before:] {
				if strings.HasPrefix(line, "crypto pki import") ||
					strings.HasPrefix(line, "ip http secure-trustpoint") ||
					line == "no ip http secure-server" || line == "ip http secure-server" {
					t.Fatalf("unchanged %s rerun changed the HTTPS setup: %q", transport, line)
				}
			}
		})
	}
}

func TestTerminalNotSupported(t *testing.T) {
	x := newIOS(t)
	x.addTP("certpush-20270210-11111111", true)
	x.secureTP = "certpush-20270210-11111111"
	x.noTerminal = true
	err := dev(t, x, nil).Install(context.Background(), certificate(t))
	if err == nil || !strings.Contains(err.Error(), "try transfer scp") || !errors.Is(err, ciscocli.ErrCLI) || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("got %v", err)
	}
	// The rejected command is in the error, with the one-time passphrase hidden.
	if !strings.Contains(err.Error(), "terminal password ***") {
		t.Fatalf("passphrase not redacted: %v", err)
	}
	if x.sent("ip http secure-trustpoint") || x.sent("no ip http secure-server") || x.saves != 0 {
		t.Fatal("changed the HTTPS server after a failed import")
	}
	if x.tps["certpush-20270210-11111111"] == nil {
		t.Fatal("removed the certificate in use")
	}
}

// A server that is off stays off, also when it already has the trustpoint
// of the certificate being installed.
func TestServerDisabled(t *testing.T) {
	for _, tp := range []string{"", newTP} {
		t.Run("trustpoint "+tp, func(t *testing.T) {
			x := newIOS(t)
			x.enabled = false
			if tp != "" {
				x.addTP(tp, true)
				x.secureTP = tp
			}
			err := dev(t, x, nil).Install(context.Background(), certificate(t))
			if err == nil || !strings.Contains(err.Error(), "not enabled") {
				t.Fatalf("got %v", err)
			}
			if strings.ContainsAny(err.Error(), "\r\n") || strings.Contains(err.Error(), "HTTP secure server status:") {
				t.Fatal("disabled-server error included the device status response")
			}
			if x.enabled || x.sent("crypto pki import") || x.sent("ip http") || x.saves != 0 {
				t.Fatal("changed the device")
			}
		})
	}
}

// A server with several certificates is asked for the one that was
// installed, by a name of that certificate, not by the address it is at.
func TestServesOtherAsksByName(t *testing.T) {
	pair := func(names ...string) (tls.Certificate, *x509.Certificate) {
		c, k := testcert.SelfSigned(names...)
		p, err := tls.X509KeyPair(c, k)
		if err != nil {
			t.Fatal(err)
		}
		return p, p.Leaf
	}
	fallback, _ := pair("other.example.com")
	named, leaf := pair("sw1.example.com")
	stale, _ := pair("sw2.example.com")
	_, renewed := pair("sw2.example.com")
	_, wildcard := pair("*.example.com")
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		switch h.ServerName {
		case "sw1.example.com":
			return &named, nil
		case "sw2.example.com":
			return &stale, nil
		}
		return &fallback, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.NotFoundHandler(), ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(l)
	defer srv.Close()
	d := &Device{cfg: Config{HTTPSAddr: l.Addr().String()}}
	for _, c := range []struct {
		name string
		leaf *x509.Certificate
		want bool
	}{{"served by name", leaf, false}, {"another one by name", renewed, true}, {"no name to ask for", wildcard, false}} {
		if got := d.servesOther(context.Background(), c.leaf); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestEnable(t *testing.T) {
	x := newIOS(t)
	x.srv.Prompt = "sw1>"
	orig := x.srv.OnLine
	stage := 0
	x.srv.OnLine = func(l string) string {
		switch {
		case stage == 0 && l == "enable":
			stage = 1
			x.srv.Prompt = "Password: "
			return ""
		case stage == 1:
			stage = 2
			if l != "s3cret" {
				x.srv.Prompt = "sw1>"
				return "% Bad passwords"
			}
			x.srv.Prompt = "sw1#"
			return ""
		}
		return orig(l)
	}
	if err := dev(t, x, func(c *Config) { c.EnablePassword = "s3cret" }).Install(context.Background(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	if x.secureTP != newTP {
		t.Fatal("not bound")
	}
}

func TestConfig(t *testing.T) {
	if _, err := New(Config{SSH: sshx.Config{Host: "h", User: "u"}, Transfer: "tftp"}); err == nil {
		t.Error("bad transfer accepted")
	}
	if _, err := New(Config{SSH: sshx.Config{Host: "h", User: "u"}, FileSystem: "bootflash:/x;y"}); err == nil {
		t.Error("bad file system accepted")
	}
	t.Setenv("CERTPUSH_CISCOIOSXE_HOST", "sw1.example.com:2222")
	t.Setenv("CERTPUSH_CISCOIOSXE_USER", "admin")
	t.Setenv("CERTPUSH_CISCOIOSXE_KEY_FILE", "/k")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil || d.Address() != "sw1.example.com:443" || c.Transfer != TransferTerminal || c.FileSystem != "bootflash:" {
		t.Fatalf("%v %v %+v", err, d.Address(), c)
	}
}

// IOS XE removes the named trustpoint and zeros a named key separately:
// https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/a1/sec-a1-cr-book/sec-cr-c1.html
func TestCleanupPreservesSharedPrefixObjects(t *testing.T) {
	x := newIOS(t)
	const old = "certpush-20270210-11111111"
	const manualKey = "certpush-operator-key"
	x.addTP(old, true).key = manualKey
	x.keys[manualKey] = "rsa"
	x.secureTP = old
	manual := []string{"certpush-operator", "certpush-other-20270210-22222222"}
	for _, name := range manual {
		x.addTP(name, true)
	}
	cert := certificate(t)
	if err := devServing(t, x, cert).Install(t.Context(), cert); err != nil {
		t.Fatal(err)
	}
	if x.tps[old] != nil || x.secureTP != newTP {
		t.Fatal("the owned old trustpoint should be replaced and pruned")
	}
	for _, name := range manual {
		if x.tps[name] == nil || x.keys[name] == "" {
			t.Errorf("removed a neighboring trustpoint or key with a shared prefix: %q", name)
		}
	}
	if x.keys[manualKey] == "" {
		t.Error("zeroized a manually named key that the old trustpoint used")
	}
}

// Catalyst IOS XE 17.12 reports an available identity with the status on
// the heading line. CA certificates also have a status on their headings.
// https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/223258-install-web-admin-certificates-on.html
func TestInlineCertificateStatusReadback(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		identity    bool
	}{
		{"available identity and CA", "Certificate  Status: Available\n\nCA Certificate  Status: Available", true},
		{"CA only", "CA Certificate  Status: Available", false},
		{"unavailable identity", "Certificate  Status: Pending", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIOS(t)
			orig := x.srv.OnLine
			x.srv.OnLine = func(line string) string {
				reply := orig(line)
				if line == "show crypto pki certificates "+newTP {
					return tc.reply
				}
				return reply
			}
			err := dev(t, x, nil).Install(t.Context(), certificate(t))
			if tc.identity {
				if err != nil || x.secureTP != newTP || x.saves != 1 {
					t.Fatalf("want a saved binding for the available identity: %v", err)
				}
			} else if err == nil || x.secureTP == newTP || x.saves != 0 {
				t.Fatalf("must not bind or save without an available identity: %v", err)
			}
		})
	}
}

// The trustpoint name holds only the end of the serial number. A trustpoint
// of this name with another certificate is never taken for this one; the
// same certificate is (Cisco's Catalyst 9300 guide, document 223258, prints
// "Certificate Serial Number (hex):" in each block).
func TestExistingTrustpointSerial(t *testing.T) {
	for _, tc := range []struct {
		name, serial string
		same         bool
	}{
		{"same serial, leading zero and other case", "04abCDef012345", true},
		{"another serial with the same end", "07ABCDEF012345", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIOS(t)
			x.addTP(newTP, true)
			x.secureTP = newTP
			orig := x.srv.OnLine
			x.srv.OnLine = func(l string) string {
				out := orig(l)
				if l == "show crypto pki certificates "+newTP {
					return "Certificate  Status: Available\n  Certificate Serial Number (hex): " + tc.serial +
						"\n\nCA Certificate  Status: Available\n  Certificate Serial Number (hex): 04ABCDEF012345"
				}
				return out
			}
			err := dev(t, x, nil).Install(t.Context(), certificate(t))
			if !tc.same {
				if err == nil || !strings.Contains(err.Error(), "another serial number") {
					t.Fatalf("got %v", err)
				}
				if x.sent("configure terminal") || x.saves != 0 {
					t.Fatal("changed the device for another certificate")
				}
				return
			}
			if err != nil || x.sent("crypto pki import") || x.saves != 1 {
				t.Fatalf("the same certificate: %v, imported %t, %d saves", err, x.sent("crypto pki import"), x.saves)
			}
		})
	}
}

// A trustpoint of this name without a certificate is left from an import
// that failed: it goes and the import runs again. One that something uses is
// left alone, and nothing is changed.
func TestLeftoverTrustpoint(t *testing.T) {
	t.Run("unused", func(t *testing.T) {
		x := newIOS(t)
		x.addTP(newTP, false)
		if err := dev(t, x, nil).Install(t.Context(), certificate(t)); err != nil {
			t.Fatal(err)
		}
		if !x.sent("no crypto pki trustpoint "+newTP) || x.tps[newTP] == nil || !x.tps[newTP].cert || x.secureTP != newTP {
			t.Fatal("the leftover trustpoint wasn't replaced")
		}
	})
	t.Run("in use", func(t *testing.T) {
		x := newIOS(t)
		x.addTP(newTP, false)
		x.addTP("theirs", true).chain = newTP
		x.secureTP = "theirs"
		err := dev(t, x, nil).Install(t.Context(), certificate(t))
		if err == nil || !strings.Contains(err.Error(), "is in use") {
			t.Fatalf("got %v", err)
		}
		if x.sent("configure terminal") || x.saves != 0 || x.secureTP != "theirs" {
			t.Fatal("changed the device")
		}
	})
}

// An import whose answer never comes ends at the timeout, and the HTTPS
// server keeps its certificate.
func TestImportAnswerNeverComes(t *testing.T) {
	x := newIOS(t)
	x.addTP("theirs", true)
	x.secureTP = "theirs"
	orig := x.srv.OnLine
	x.srv.OnLine = func(l string) string {
		if l == "quit" {
			time.Sleep(2 * time.Second)
		}
		return orig(l)
	}
	err := dev(t, x, func(c *Config) { c.Timeout = 300 * time.Millisecond }).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want unknown timeout, got %v", err)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.secureTP != "theirs" || x.saves != 0 || x.restarts != 0 {
		t.Fatal("changed the HTTPS server after an import that never answered")
	}
}

func TestConfigErrors(t *testing.T) {
	for name, c := range map[string]Config{
		"no host":    {SSH: sshx.Config{User: "u"}},
		"no user":    {SSH: sshx.Config{Host: "h"}},
		"bad prefix": {SSH: sshx.Config{Host: "h", User: "u"}, NamePrefix: "1x"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	d, err := New(Config{SSH: sshx.Config{Host: "h", User: "u"}})
	if err != nil || d.cfg.Timeout != 60*time.Second || d.cfg.NamePrefix != "certpush" || d.Name() != "ciscoiosxe" {
		t.Fatalf("%v %+v", err, d)
	}
	t.Setenv("CERTPUSH_CISCOIOSXE_HOST", "sw1.example.com")
	t.Setenv("CERTPUSH_CISCOIOSXE_USER", "admin")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "KEY_FILE or CERTPUSH_CISCOIOSXE_PASSWORD") {
		t.Fatalf("no password or key: %v", err)
	}
	t.Setenv("CERTPUSH_CISCOIOSXE_PASSWORD", "pw")
	t.Setenv("CERTPUSH_CISCOIOSXE_TIMEOUT", "soon")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("a bad timeout accepted")
	}
}

// A trustpoint that starts to use an old certpush key pair after clean-up
// listed the key pairs keeps it: the references are read after the listing.
func TestKeyPairTakenDuringCleanupStays(t *testing.T) {
	x := newIOS(t)
	const old = "certpush-20270210-11111111"
	x.keys[old] = "rsa" // left from an earlier run, no trustpoint uses it
	orig := x.srv.OnLine
	x.srv.OnLine = func(l string) string {
		out := orig(l)
		if l == "show crypto key mypubkey ec" {
			x.mu.Lock()
			x.addTP("theirs", true).key = old
			x.mu.Unlock()
		}
		return out
	}
	cert := certificate(t)
	if err := devServing(t, x, cert).Install(t.Context(), cert); err != nil {
		t.Fatal(err)
	}
	if !x.sent("show crypto key mypubkey ec") || x.sent("crypto key zeroize rsa "+old) || x.keys[old] == "" {
		t.Fatal("removed a key pair a trustpoint uses")
	}
}

// The same when the trustpoint appears between the removals of two key
// pairs: each removal reads the references again.
func TestKeyPairTakenBetweenRemovalsStays(t *testing.T) {
	x := newIOS(t)
	const a, b = "certpush-20270210-11111111", "certpush-20270310-22222222"
	x.keys[a], x.keys[b] = "rsa", "rsa"
	orig := x.srv.OnLine
	x.srv.OnLine = func(l string) string {
		out := orig(l)
		if l == "crypto key zeroize rsa "+a || l == "yes" {
			x.mu.Lock()
			if x.keys[a] == "" && x.tps["theirs"] == nil {
				x.addTP("theirs", true).key = b
			}
			x.mu.Unlock()
		}
		return out
	}
	cert := certificate(t)
	if err := devServing(t, x, cert).Install(t.Context(), cert); err != nil {
		t.Fatal(err)
	}
	if x.keys[a] != "" {
		t.Fatal("the unused key pair is still there")
	}
	if x.sent("crypto key zeroize rsa "+b) || x.keys[b] == "" {
		t.Fatal("removed a key pair a trustpoint took between the removals")
	}
}

// The documented import boundary takes a PKCS #12 container. Verify what
// certpush stages when only the leaf and key are supplied; this stand-in
// does not establish which trust chains individual IOS XE releases accept.
// https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/a1/sec-a1-cr-book/sec-a1-cr-book_chapter_0111.html
func TestLeafOnlyTerminalImportHasOneCertificate(t *testing.T) {
	x := newIOS(t)
	c := certificate(t)
	c.CertPEM, _ = certpush.SplitLeaf(c.CertPEM)
	if err := dev(t, x, nil).Install(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if len(x.imported) != 1 || x.secureTP != newTP {
		t.Fatal("wanted one package bound to the new trustpoint")
	}
	var leaves int
	want, err := certpush.LeafFromPEM(c.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range x.imported[0] {
		if block.Type != "CERTIFICATE" {
			continue
		}
		leaves++
		got, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !got.Equal(want) {
			t.Fatal("the package contained a different certificate")
		}
	}
	if leaves != 1 {
		t.Fatalf("wanted only the supplied leaf, got %d certificates", leaves)
	}
}

// Hold a named CLI command before the stand-in applies it, then cancel its
// session. Cancellation must not save or retire the previous trustpoint.
// https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/223258-install-web-admin-certificates-on.html
func TestIOSXECancellationAtNamedCommands(t *testing.T) {
	for _, tc := range []struct {
		name, command   string
		prefix, unknown bool
	}{
		{"read HTTPS status", "show ip http server secure status", false, false},
		{"read configuration", "show running-config", false, false},
		{"prepare import", "crypto pki import ", true, true},
		{"finish staged upload", "quit", false, true},
		{"bind trustpoint", "ip http secure-trustpoint ", true, true},
		{"stop HTTPS for restart", "no ip http secure-server", false, true},
		{"enable HTTPS", "ip http secure-server", false, true},
		{"save configuration", "write memory", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIOS(t)
			const old = "certpush-20260210-11111111"
			x.addTP(old, true)
			x.secureTP = old
			base := x.srv.OnLine
			reached := make(chan struct{})
			release := make(chan struct{})
			defer close(release)
			var held atomic.Bool
			x.srv.OnLine = func(line string) string {
				if (line == tc.command || tc.prefix && strings.HasPrefix(line, tc.command)) &&
					held.CompareAndSwap(false, true) {
					close(reached)
					<-release
					return ""
				}
				return base(line)
			}
			c := certificate(t)
			d := dev(t, x, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- d.Install(ctx, c) }()
			select {
			case <-reached:
				cancel()
			case err := <-done:
				t.Fatalf("did not reach %s: %v", tc.name, err)
			case <-ctx.Done():
				t.Fatalf("did not reach %s", tc.name)
			}
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
					t.Fatalf("cancellation disposition (unknown=%v): %v", tc.unknown, err)
				}
			case <-time.After(8 * time.Second):
				t.Fatal("cancellation did not return")
			}
			x.mu.Lock()
			defer x.mu.Unlock()
			if x.saves != 0 || x.tps[old] == nil || x.keys[old] == "" {
				t.Fatal("the interrupted command was followed by a save or retirement")
			}
		})
	}
}

// The local shell processes the command before losing its reply. Even if
// the save already reached the stand-in, a lost reply is not confirmation
// and must not authorize retirement of the old trustpoint.
// https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/223258-install-web-admin-certificates-on.html
func TestIOSXELostRepliesAtNamedCommands(t *testing.T) {
	for _, command := range []string{
		"show ip http server secure status",
		"show running-config",
		"quit",
		"ip http secure-trustpoint " + newTP,
		"no ip http secure-server",
		"ip http secure-server",
		"write memory",
	} {
		t.Run(command, func(t *testing.T) {
			x := newIOS(t)
			const old = "certpush-20260210-11111111"
			x.addTP(old, true)
			x.secureTP = old
			base := x.srv.OnLine
			var dropped atomic.Bool
			x.srv.OnLine = func(line string) string {
				reply := base(line)
				if line == command && dropped.CompareAndSwap(false, true) {
					return "\x00close"
				}
				return reply
			}
			d := dev(t, x, func(c *Config) { c.Timeout = time.Second })
			err := d.Install(t.Context(), certificate(t))
			wantUnknown := command != "show ip http server secure status" && command != "show running-config"
			if err == nil || !dropped.Load() || errors.Is(err, certpush.ErrOutcomeUnknown) != wantUnknown {
				t.Fatalf("wanted interrupted command (unknown=%v), got %v", wantUnknown, err)
			}
			x.mu.Lock()
			defer x.mu.Unlock()
			wantSaves := 0
			if command == "write memory" {
				wantSaves = 1 // the fake ran the command, but never acknowledged it
			}
			if x.saves != wantSaves || x.tps[old] == nil || x.keys[old] == "" {
				t.Fatal("a lost reply caused a replayed save or retired the previous trustpoint")
			}
		})
	}
}

// These failures all have a complete or interrupted local CLI exchange,
// not a real appliance. In particular a complete prompt is not evidence
// that the new identity or startup configuration has been committed.
func TestIOSXEIncompleteMutationEvidence(t *testing.T) {
	const old = "certpush-20260210-11111111"
	const opaque = "fixture-private-content"
	for _, tc := range []struct {
		name, command, reply string
		apply, unknown       bool
	}{
		{"import receipt missing identity", "show crypto pki certificates " + newTP, opaque, true, true},
		{"post-import identity reply lost", "show crypto pki certificates " + newTP, "\x00close", true, true},
		{"post-import serial mismatch", "show crypto pki certificates " + newTP, "Certificate\n  Certificate Serial Number (hex): 04ABCDEF012346", true, true},
		{"save receipt missing OK", "write memory", opaque, true, true},
		{"save explicit refusal", "write memory", "% Error: " + opaque, false, true},
		{"leftover removal explicit refusal", "no crypto pki trustpoint " + newTP, "% Error: " + opaque, false, false},
		{"leftover removal reply lost", "no crypto pki trustpoint " + newTP, "\x00close", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIOS(t)
			x.addTP(old, true)
			x.secureTP = old
			leftover := strings.HasPrefix(tc.command, "no crypto pki trustpoint")
			if leftover {
				x.addTP(newTP, false)
			}
			base := x.srv.OnLine
			var hit atomic.Int32
			x.srv.OnLine = func(line string) string {
				if line == tc.command {
					hit.Add(1)
					if tc.apply {
						_ = base(line)
					}
					return tc.reply
				}
				return base(line)
			}
			err := dev(t, x, nil).Install(t.Context(), certificate(t))
			if err == nil || hit.Load() != 1 || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("disposition or dispatch count: %v, %d", err, hit.Load())
			}
			var refusal interface{ DeviceRefused() }
			if errors.As(err, &refusal) == tc.unknown {
				t.Fatalf("wrong explicit refusal disposition: %v", err)
			}
			assertNoIOSXEErrorText(t, err, opaque)
			if leftover && x.sent("crypto pki import ") {
				t.Fatal("import followed unconfirmed removal")
			}
			if tc.command != "write memory" && (x.sent("ip http secure-trustpoint ") || x.sent("write memory")) {
				t.Fatal("follow-on binding or save")
			}
			x.mu.Lock()
			defer x.mu.Unlock()
			if x.tps[old] == nil || x.keys[old] == "" {
				t.Fatal("retired previous identity")
			}
		})
	}
}

// A later command may explicitly refuse without undoing earlier accepted
// changes. The overall outcome must not advertise a definitive refusal;
// the same refusal before any change remains definite.
func TestIOSXERefusalAfterPriorMutation(t *testing.T) {
	const old = "certpush-20260210-11111111"
	const opaque = "fixture-private-content"
	for _, tc := range []struct {
		name, command                                string
		existing, bound, leftover, unknown, recovery bool
	}{
		{name: "initial bind refusal", command: "ip http secure-trustpoint " + newTP, existing: true},
		{name: "bind refusal after import", command: "ip http secure-trustpoint " + newTP, unknown: true},
		{name: "disable refusal after bind", command: "no ip http secure-server", existing: true, unknown: true, recovery: true},
		{name: "enable refusal after disable", command: "ip http secure-server", existing: true, unknown: true, recovery: true},
		{name: "save refusal with unchanged binding", command: "write memory", existing: true, bound: true},
		{name: "save refusal after binding", command: "write memory", existing: true, unknown: true},
		{name: "import refusal before any change", command: "crypto pki import "},
		{name: "import refusal after leftover removal", command: "crypto pki import ", leftover: true, unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIOS(t)
			x.addTP(old, true)
			x.secureTP = old
			if tc.existing || tc.leftover {
				x.addTP(newTP, tc.existing)
			}
			if tc.bound {
				x.secureTP = newTP
			}
			base := x.srv.OnLine
			var attempts atomic.Int32
			var statusReads atomic.Int32
			x.srv.OnLine = func(line string) string {
				if line == "show ip http server secure status" {
					statusReads.Add(1)
				}
				matches := line == tc.command || (tc.command == "crypto pki import " && strings.HasPrefix(line, tc.command))
				if matches && attempts.Add(1) == 1 {
					return "% Error: " + opaque
				}
				return base(line)
			}
			err := dev(t, x, nil).Install(t.Context(), certificate(t))
			if err == nil || !errors.Is(err, ciscocli.ErrCLI) || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("wrong disposition: %v", err)
			}
			var refusal interface{ DeviceRefused() }
			if errors.As(err, &refusal) == tc.unknown {
				t.Fatal("refusal marker conflicts with overall outcome")
			}
			assertNoIOSXEErrorText(t, err, opaque)
			if tc.unknown && !strings.Contains(devmsg.Safe(err), "publication outcome unknown") {
				t.Fatalf("safe summary not unknown: %v", err)
			}
			wantAttempts := int32(1)
			if tc.command == "ip http secure-server" {
				// One recovery enable is allowed only after fresh affirmative
				// disabled status and exact requested binding, followed by
				// another readback. No save, import, or binding is replayed.
				wantAttempts = 2
				if statusReads.Load() != 3 {
					t.Fatalf("missing recovery readback: %d status reads", statusReads.Load())
				}
			}
			if attempts.Load() != wantAttempts {
				t.Fatalf("unexpected command replay: %d attempts", attempts.Load())
			}
			if tc.recovery {
				if !strings.Contains(err.Error(), "on again with the requested trustpoint") ||
					!strings.Contains(err.Error(), "not saved") || !strings.Contains(err.Error(), "verify before retrying") {
					t.Fatalf("verified recovery misreported: %v", err)
				}
				var binds, imports int
				for _, line := range x.srv.Lines() {
					if strings.HasPrefix(line, "ip http secure-trustpoint ") {
						binds++
					}
					if strings.HasPrefix(line, "crypto pki import ") {
						imports++
					}
				}
				if binds != 1 || imports != 0 {
					t.Fatalf("recovery replayed binding/import: %d/%d", binds, imports)
				}
				if tc.command == "no ip http secure-server" && (statusReads.Load() != 2 || x.sent("ip http secure-server")) {
					t.Fatal("recovery enabled without observing a disabled server")
				}
			}
			if tc.command != "write memory" && x.sent("write memory") {
				t.Fatal("saved after failed phase")
			}
			if tc.command == "crypto pki import " && x.sent("ip http secure-trustpoint ") {
				t.Fatal("bound after refused import")
			}
			x.mu.Lock()
			defer x.mu.Unlock()
			if x.saves != 0 || x.tps[old] == nil || x.keys[old] == "" {
				t.Fatal("committed incomplete installation or retired prior identity")
			}
			if tc.recovery && (!x.enabled || x.secureTP != newTP) {
				t.Fatal("recovery did not leave requested binding enabled")
			}
		})
	}
}

func assertNoIOSXEErrorText(t *testing.T, err error, secret string) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("remote content exposed through error tree")
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			assertNoIOSXEErrorText(t, child, secret)
		}
	case interface{ Unwrap() error }:
		assertNoIOSXEErrorText(t, e.Unwrap(), secret)
	}
}

func TestIOSXERecoveryNeedsAffirmativeStatus(t *testing.T) {
	const old = "certpush-20260210-11111111"
	for _, tc := range []struct{ name, status string }{
		{"missing status", "HTTP secure server trustpoint: " + newTP},
		{"unknown status", "HTTP secure server status: Pending\nHTTP secure server trustpoint: " + newTP},
		{"duplicate status", "HTTP secure server status: Disabled\nHTTP secure server status: Enabled\nHTTP secure server trustpoint: " + newTP},
		{"foreign binding", "HTTP secure server status: Disabled\nHTTP secure server trustpoint: foreign"},
		{"duplicate binding", "HTTP secure server status: Disabled\nHTTP secure server trustpoint: " + newTP + "\nHTTP secure server trustpoint: foreign"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIOS(t)
			x.addTP(old, true)
			x.secureTP = old
			base := x.srv.OnLine
			var dropped atomic.Bool
			x.srv.OnLine = func(line string) string {
				if line == "no ip http secure-server" && dropped.CompareAndSwap(false, true) {
					_ = base(line)
					return "\x00close"
				}
				if dropped.Load() && line == "show ip http server secure status" {
					return tc.status
				}
				return base(line)
			}
			err := dev(t, x, nil).Install(t.Context(), certificate(t))
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "may be off now") {
				t.Fatalf("recovery disposition: %v", err)
			}
			if x.sent("ip http secure-server") || x.sent("write memory") {
				t.Fatal("enabled or saved without affirmative exact recovery evidence")
			}
		})
	}
}

func TestIOSXERecoveryDoesNotReplayAcknowledgelessEnable(t *testing.T) {
	x := newIOS(t)
	const old = "certpush-20260210-11111111"
	x.addTP(old, true)
	x.secureTP = old
	base := x.srv.OnLine
	var enables atomic.Int32
	x.srv.OnLine = func(line string) string {
		out := base(line)
		if line == "ip http secure-server" && enables.Add(1) == 1 {
			return "\x00close"
		}
		return out
	}
	err := dev(t, x, nil).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || enables.Load() != 1 || x.sent("write memory") {
		t.Fatalf("lost enabled reply was replayed or saved: %v, %d enables", err, enables.Load())
	}
}

func TestIOSXESCPMutationCleanupGuard(t *testing.T) {
	for _, tc := range []struct {
		name, failure    string
		unknown, cleanup bool
	}{
		{"complete import refusal", "% Error: fixture refusal", false, true},
		{"lost import reply", "\x00close", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIOS(t)
			x.addTP("old", true)
			x.secureTP = "old"
			base := x.srv.OnLine
			var attempts atomic.Int32
			x.srv.OnLine = func(line string) string {
				if strings.HasPrefix(line, "crypto pki import ") {
					attempts.Add(1)
					return tc.failure
				}
				return base(line)
			}
			err := dev(t, x, func(c *Config) { c.Transfer = TransferSCP }).Install(t.Context(), certificate(t))
			if err == nil || attempts.Load() != 1 || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("wrong disposition: %v", err)
			}
			if x.sent("end") != tc.cleanup || x.sent("delete /force ") != tc.cleanup || x.sent("ip http secure-trustpoint ") || x.sent("write memory") {
				t.Fatal("incorrect cleanup or follow-on mutation")
			}
			_, staged := x.srv.File("bootflash:" + newTP + ".p12")
			if staged == tc.cleanup {
				t.Fatalf("staged file presence %v, expected cleanup %v", staged, tc.cleanup)
			}
			if !tc.cleanup && !strings.Contains(err.Error(), "staging file may remain") {
				t.Fatal("missing staging warning")
			}
		})
	}
}

func TestIOSXELostSCPDeleteStopsBeforeBind(t *testing.T) {
	x := newIOS(t)
	x.addTP("old", true)
	x.secureTP = "old"
	base := x.srv.OnLine
	var deletes atomic.Int32
	x.srv.OnLine = func(line string) string {
		out := base(line)
		if strings.HasPrefix(line, "delete /force ") {
			deletes.Add(1)
			return "\x00close"
		}
		return out
	}
	err := dev(t, x, func(c *Config) { c.Transfer = TransferSCP }).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || deletes.Load() != 1 || x.sent("ip http secure-trustpoint ") || x.sent("write memory") {
		t.Fatalf("continued after lost staging delete: %v", err)
	}
}

func TestIOSXEPostRestartStatusUnknownStopsSave(t *testing.T) {
	for _, response := range []string{"\x00close", "HTTP secure server status: Enabled", "HTTP secure server status: Enabled\nHTTP secure server trustpoint: " + newTP + "\nHTTP secure server trustpoint: " + newTP,
		"HTTP secure server status: Enabled\nHTTP secure server trustpoint: foreign", "HTTP secure server status: Disabled\nHTTP secure server trustpoint: " + newTP} {
		t.Run(fmt.Sprintf("response-%d", len(response)), func(t *testing.T) {
			x := newIOS(t)
			x.addTP("old", true)
			x.secureTP = "old"
			base := x.srv.OnLine
			var statuses atomic.Int32
			x.srv.OnLine = func(line string) string {
				if line == "show ip http server secure status" && statuses.Add(1) == 2 {
					return response
				}
				return base(line)
			}
			err := dev(t, x, nil).Install(t.Context(), certificate(t))
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || statuses.Load() != 2 || x.sent("write memory") {
				t.Fatalf("post-restart status not confirmed: %v", err)
			}
		})
	}
}

func TestIOSXERecoveryReadbackRequired(t *testing.T) {
	x := newIOS(t)
	x.addTP("old", true)
	x.secureTP = "old"
	base := x.srv.OnLine
	var statuses, enables atomic.Int32
	x.srv.OnLine = func(line string) string {
		out := base(line)
		if line == "no ip http secure-server" {
			return "\x00close"
		}
		if line == "ip http secure-server" {
			enables.Add(1)
		}
		if line == "show ip http server secure status" && statuses.Add(1) == 3 {
			return "HTTP secure server status: Disabled\nHTTP secure server trustpoint: " + newTP
		}
		return out
	}
	err := dev(t, x, nil).Install(t.Context(), certificate(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || enables.Load() != 1 || statuses.Load() != 3 || !strings.Contains(err.Error(), "recovery not confirmed") || strings.Contains(err.Error(), "is on again") || x.sent("write memory") {
		t.Fatalf("unconfirmed recovery reported success: %v", err)
	}
}
