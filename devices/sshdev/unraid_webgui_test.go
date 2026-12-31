package sshdev

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// webGUI stands in for an Unraid server: a shell for the files and an HTTPS
// listener that takes the bundle over at a reload. It follows the custom
// certificate section of Unraid's guide: the bundle is named after the
// server, its certificate must cover [servername].[localTLD] or
// *.[localTLD], and a bundle that is invalid or doesn't match is deleted,
// after which a certificate of the server's own is used. Names are read from
// the Subject Alternative Names, which the guide gives for Unraid 6.10.3 and
// later; earlier versions aren't modelled.
// https://docs.unraid.net/unraid-os/system-administration/secure-your-server/securing-your-connection/
type webGUI struct {
	*shellHost
	addr   string
	bundle string // its documented path
	fqdn   string

	mu      sync.Mutex
	serving tls.Certificate
	own     tls.Certificate
	reloads int
	// late, when set, holds a reload's certificate back until it is closed.
	// old gets a value for each client that is given the one before it.
	late    chan struct{}
	pending bool
	old     chan struct{}
}

const webGUIBundle = "unraid-bundle.pem"

func startWebGUI(t *testing.T, server, tld string) *webGUI {
	t.Helper()
	g := &webGUI{shellHost: startShellHost(t), old: make(chan struct{}, 100), fqdn: strings.ToLower(server) + "." + tld,
		bundle: "/boot/config/ssl/certs/" + server + "_unraid_bundle.pem"}
	cert, key := testcert.SelfSigned(g.fqdn)
	own, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	g.own, g.serving = own, own
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		c := g.serving
		if g.pending {
			select {
			case g.old <- struct{}{}:
			default:
			}
		}
		return &c, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	g.addr = ln.Addr().String()
	var conns sync.WaitGroup
	t.Cleanup(func() { ln.Close(); conns.Wait() })
	conns.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Go(func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			})
		}
	})
	base := g.srv.OnExec
	g.srv.OnExec = func(cmd, stdin string) (string, uint32) {
		switch {
		case cmd == "hostname -s 2>/dev/null || hostname":
			return server + "\n", 0
		case cmd == "/etc/rc.d/rc.nginx reload":
			g.reload()
			return "", 0
		case !strings.Contains(cmd, g.bundle) && !isUpload(cmd) && !strings.Contains(cmd, installLockDir):
			t.Error("a command for something other than the server's own bundle")
			return "", 1
		}
		return base(strings.ReplaceAll(cmd, g.bundle, g.path(webGUIBundle)), stdin)
	}
	return g
}

func (g *webGUI) reload() {
	next := g.own
	pem, err := os.ReadFile(g.path(webGUIBundle))
	if err == nil {
		c, err := tls.X509KeyPair(pem, pem)
		if err == nil && c.Leaf.VerifyHostname(g.fqdn) == nil {
			next = c
		} else {
			_ = os.Remove(g.path(webGUIBundle))
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reloads++
	if g.late == nil {
		g.serving = next
		return
	}
	g.pending = true
	go func(late chan struct{}) {
		<-late
		g.mu.Lock()
		defer g.mu.Unlock()
		g.serving, g.pending = next, false
	}(g.late)
}

func (g *webGUI) device(t *testing.T) *Device {
	t.Helper()
	cfg := unraidFixtureConfig(t, g.srv.Addr, "pw")
	cfg.HTTPSAddr = g.addr
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// serves checks the whole chain at the listener.
func (g *webGUI) serves(t *testing.T, d *Device, c certpush.Certificate) {
	t.Helper()
	got, err := certpush.ServedChain(t.Context(), d.Address(), g.fqdn)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(c.FullChain(), c.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	g.exactly(t, got, pair)
}

// servesOwn checks that a handshake works and gets the server's own
// certificate, the one from before any bundle.
func (g *webGUI) servesOwn(t *testing.T, d *Device) {
	t.Helper()
	got, err := certpush.ServedChain(t.Context(), d.Address(), g.fqdn)
	if err != nil {
		t.Fatal(err)
	}
	g.exactly(t, got, g.own)
}

func (g *webGUI) exactly(t *testing.T, got []*x509.Certificate, pair tls.Certificate) {
	t.Helper()
	if len(got) != len(pair.Certificate) {
		t.Fatalf("%d certificates served, want %d", len(got), len(pair.Certificate))
	}
	for i := range got {
		if string(got[i].Raw) != string(pair.Certificate[i]) {
			t.Fatalf("certificate %d of the served chain is another one", i)
		}
	}
}

func issued(rsa bool, names ...string) certpush.Certificate {
	leaf, chain, key := testcert.Issued(rsa, names...)
	return certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
}

func alone(rsa bool, names ...string) certpush.Certificate {
	selfSigned := testcert.SelfSigned
	if rsa {
		selfSigned = testcert.SelfSignedRSA
	}
	leaf, key := selfSigned(names...)
	return certpush.Certificate{CertPEM: leaf, KeyPEM: key}
}

// Every form of certificate the guide allows, one after the other on the
// same server: both key types in both directions, with and without an
// intermediate, by exact name, wildcard, and a second name.
func TestUnraidWebGUIServesEachCertificate(t *testing.T) {
	for _, s := range []struct{ server, tld string }{
		{"tower", "local"}, {"TowerLab", "example.test"}, {"tower-02", "lab.example.test"},
	} {
		t.Run(s.server+"."+s.tld, func(t *testing.T) {
			g := startWebGUI(t, s.server, s.tld)
			d := g.device(t)
			same := issued(true, g.fqdn)
			for i, c := range []certpush.Certificate{
				alone(true, g.fqdn), same, same, issued(false, g.fqdn), alone(false, g.fqdn),
				issued(true, "*."+s.tld), issued(false, s.tld, "*."+s.tld), issued(true, "other.example.test", g.fqdn),
			} {
				if err := d.Install(t.Context(), c); err != nil {
					t.Fatalf("certificate %d: %v", i, err)
				}
				g.serves(t, d, c)
				if g.read(t, webGUIBundle) != string(joinPEM(c.FullChain(), c.KeyPEM)) || len(g.leftovers(t)) != 0 {
					t.Fatalf("certificate %d: wrong bundle, or files left behind", i)
				}
			}
			if g.reloads != 8 {
				t.Errorf("%d reloads for 8 certificates", g.reloads)
			}
		})
	}
}

// The guide: a certificate that doesn't match the server's name is deleted
// and the server goes back to one of its own. The reload itself doesn't
// fail, so only the check of what is served tells. A right certificate then
// works again.
func TestUnraidWebGUIDropsAnotherServersCertificate(t *testing.T) {
	g := startWebGUI(t, "tower", "example.test")
	d := g.device(t)
	g.servesOwn(t, d)
	for name, c := range map[string]certpush.Certificate{
		"another host":               issued(true, "nas.example.test"),
		"a wildcard one level lower": issued(false, "*.lab.example.test"),
		"the domain alone":           issued(true, "example.test"),
	} {
		t.Run(name, func(t *testing.T) {
			custom := issued(true, g.fqdn)
			if err := d.Install(t.Context(), custom); err != nil {
				t.Fatal(err)
			}
			g.serves(t, d, custom)
			if err := d.Install(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			g.servesOwn(t, d)
			if g.read(t, webGUIBundle) != "(missing)" {
				t.Fatal("the stand-in kept a bundle for another name")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := certpush.Verify(ctx, d.Address(), g.fqdn, c.CertPEM); err == nil {
				t.Error("the check passed for a certificate the server doesn't serve")
			}
			if len(g.leftovers(t)) != 0 {
				t.Error("files left behind")
			}
		})
	}
	right := issued(false, g.fqdn)
	if err := d.Install(t.Context(), right); err != nil {
		t.Fatal(err)
	}
	g.serves(t, d, right)
}

// A reload that returns before the listener has the new certificate: the
// check sees the old one, and must look again and not give up. The new one
// is held back until the check has been given the old one.
func TestUnraidWebGUIReloadShowsLate(t *testing.T) {
	g := startWebGUI(t, "tower", "local")
	d := g.device(t)
	g.late = make(chan struct{})
	c := issued(true, g.fqdn)
	if err := d.Install(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	checked := make(chan error, 1)
	go func() { checked <- certpush.Verify(ctx, d.Address(), g.fqdn, c.CertPEM) }()
	select {
	case <-g.old:
	case err := <-checked:
		t.Fatalf("the check ended before it was given the old certificate: %v", err)
	case <-ctx.Done():
		t.Fatal("the check never asked the listener")
	}
	close(g.late)
	if err := <-checked; err != nil {
		t.Fatal(err)
	}
	g.serves(t, d, c)
}

// Once a run was cut short, the listener is on the old certificate or the
// new one. This looks after the cancelled run has returned, not at whether
// the listener answers all the while. A held command stands for the network
// going away during it.
func TestUnraidWebGUIServesOldOrNewAfterCancel(t *testing.T) {
	for _, c := range []struct {
		name    string
		command func(string) bool
		new     bool
	}{
		{"host name", func(s string) bool { return strings.HasPrefix(s, "hostname") }, false},
		{"upload", isUpload, false},
		{"reload", func(s string) bool { return s == "/etc/rc.d/rc.nginx reload" }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := startWebGUI(t, "tower", "local")
			d := g.device(t)
			old, next := issued(true, g.fqdn), issued(false, g.fqdn)
			if err := d.Install(t.Context(), old); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			answer := g.srv.OnExec
			g.srv.OnExec = func(cmd, stdin string) (string, uint32) {
				out, code := answer(cmd, stdin)
				if c.command(cmd) {
					cancel()
					<-t.Context().Done() // the reply never comes
				}
				return out, code
			}
			err := d.Install(ctx, next)
			if err == nil {
				t.Fatal("a cancelled run reported success")
			}
			want := old
			if c.new {
				want = next
			}
			g.serves(t, d, want)
		})
	}
}

// Other HTTPS ports are a setting of Unraid's, so the check must be able to
// look there; without one it looks at 443 of the SSH host.
func TestUnraidHTTPSAddress(t *testing.T) {
	cfg := unraidFixtureConfig(t, "tower.local:2222", "pw")
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if d.Address() != net.JoinHostPort("tower.local", "443") {
		t.Errorf("default address %s", d.Address())
	}
	t.Setenv(EnvHTTPSAddr, "tower.local:8443")
	if cfg, err = PresetConfigFromEnv("unraid"); err != nil {
		t.Fatal(err)
	}
	if d, err = New(cfg); err != nil || d.Address() != "tower.local:8443" {
		t.Errorf("address from the setting: %v, %v", d.Address(), err)
	}
}

// The preset logs in as root, Unraid's only user with a shell, unless told
// otherwise.
func TestUnraidDefaultUser(t *testing.T) {
	clearSSHEnv(t)
	t.Setenv(EnvHost, "tower.local")
	t.Setenv(EnvPassword, "pw")
	cfg, err := PresetConfigFromEnv("unraid")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.User != "root" || cfg.RSAOnly {
		t.Errorf("user %q, RSA only %t", cfg.User, cfg.RSAOnly)
	}
}

// Copies of an earlier run that never ended, or its lock, stop the next run
// before the server's bundle changes, and the check before an order says so
// too, so no certificate is used up.
func TestUnraidUnfinishedRunStopsTheNext(t *testing.T) {
	for _, left := range []string{"recovery copy", "lock"} {
		t.Run(left, func(t *testing.T) {
			g := startWebGUI(t, "TowerLab", "local")
			d := g.device(t)
			old := issued(true, g.fqdn)
			if err := d.Install(t.Context(), old); err != nil {
				t.Fatal(err)
			}
			if left == "lock" {
				if err := os.Mkdir(g.path("install-lock"), 0o700); err != nil {
					t.Fatal(err)
				}
			} else {
				g.write(t, webGUIBundle+oldSuffix, "an earlier bundle")
			}
			for what, err := range map[string]error{
				"install":            d.Install(t.Context(), issued(false, g.fqdn)),
				"check before order": d.CheckBeforeOrder(t.Context(), []string{g.fqdn}),
			} {
				if err == nil {
					t.Errorf("%s went on over what an unfinished run left", what)
				} else if strings.Contains(err.Error(), "TowerLab") {
					t.Errorf("%s: the error repeats the name the host answered", what)
				}
			}
			g.serves(t, d, old)
			if g.reloads != 1 {
				t.Errorf("%d reloads, want the first install's only", g.reloads)
			}
		})
	}
}

// The stand-in itself: a bundle for the name is served, anything else isn't.
func TestWebGUIStandIn(t *testing.T) {
	g := startWebGUI(t, "tower", "local")
	served := func() *x509.Certificate {
		c, err := certpush.Served(t.Context(), g.addr, g.fqdn)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := served()
	for _, bundle := range []string{"", "not a bundle"} {
		g.write(t, webGUIBundle, bundle)
		g.reload()
		if !served().Equal(first) || g.read(t, webGUIBundle) != "(missing)" {
			t.Errorf("bundle %q: kept, or its own certificate isn't served", bundle)
		}
	}
}
