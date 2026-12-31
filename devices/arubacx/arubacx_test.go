package arubacx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const previous = "certpush0123456789abcdef01234567"

type fakeCX struct {
	root                                                    *x509.CertPool
	mu                                                      sync.Mutex
	running, startup, shared                                string
	entries                                                 map[string]tls.Certificate
	events                                                  []string
	rejectImport, rejectSave, stall                         bool
	rejectPrune, rejectPruneSave, shareAfterSave            bool
	saves                                                   int
	importReply                                             string // answers a rejected import; empty echoes the input
	disconnectOnBind, disconnectOnCheck                     bool
	disconnectOnRollback, saveReplyLost, disconnectOnCreate bool
	rebindAfterRollback                                     bool
	rolledBack                                              bool
	rollbackReads                                           int
	stagedName                                              string
	interruptImport                                         func()
}

func (f *fakeCX) event(line string) { f.events = append(f.events, line) }

// The import dialogue (including terminal EOF), prompts, configured/default
// table and binding syntax follow the AOS-CX 10.10 Security Guide (8360):
// https://www.arubanetworks.com/techdocs/AOS-CX/10.10/PDF/security_8360.pdf
// The persistence response follows write memory in the AOS-CX 10.10 CLI Guide:
// https://www.arubanetworks.com/techdocs/AOS-CX/10.10/PDF/cli_4100i.pdf#page=193
// Rejected import models completion without the documented success phrase and
// an echoed input payload. It does not assume a particular error string.
func (f *fakeCX) serve(ch ssh.Channel) {
	defer ch.Close()
	r := bufio.NewReader(ch)
	mode, slot := "", ""
	prompt := func() { fmt.Fprintf(ch, "switch%s# ", mode) }
	prompt()
	for {
		line, err := r.ReadString('\r')
		if err != nil {
			return
		}
		line = strings.TrimSuffix(line, "\r")
		fmt.Fprintf(ch, "%s\r\n", line) // appliance echoes input
		f.mu.Lock()
		f.event(line)
		switch {
		case line == "no page" && mode == "":
			if f.stall {
				f.mu.Unlock()
				_, _ = r.ReadByte() // waits until context cancellation closes SSH
				return
			}
		case line == "show crypto pki application":
			if f.rebindAfterRollback && f.rolledBack {
				f.rollbackReads++
				if f.rollbackReads == 2 {
					f.running = f.stagedName
				}
			}
			if mode == "(config)" && f.disconnectOnCheck {
				f.mu.Unlock()
				return // Lose SSH before receiving the new configuration state.
			}
			fmt.Fprintln(ch, "Associated  fake-certificate  fake-status")
			fmt.Fprintln(ch, "-----------------------  ----------------  -----------")
			if f.running == "" {
				fmt.Fprintln(ch, "https-server  not configured, using local-cert")
			} else {
				fmt.Fprintf(ch, "https-server  %s  valid\r\n", f.running)
			}
			if f.shared != "" {
				fmt.Fprintf(ch, "syslog-client  %s  valid\r\n", f.shared)
			}
		case line == "configure terminal" && mode == "":
			mode = "(config)"
		case strings.HasPrefix(line, "crypto pki certificate ") && mode == "(config)":
			slot = strings.TrimPrefix(line, "crypto pki certificate ")
			f.stagedName = slot
			if !ownedName.MatchString(slot) {
				f.mu.Unlock()
				return
			}
			mode = "(config-cert-" + slot + ")"
			if f.disconnectOnCreate {
				f.mu.Unlock()
				return
			}
		case line == "import terminal ta-profile test-root" && slot != "":
			fmt.Fprintln(ch, "fake: paste it, then ctrl-D:")
			input, readErr := r.ReadBytes(4)
			if readErr != nil {
				f.mu.Unlock()
				return
			}
			raw := input[:len(input)-1]
			if f.interruptImport != nil {
				fmt.Fprintln(ch, "synthetic-private-detail")
				f.interruptImport()
				f.mu.Unlock()
				return
			}
			if f.rejectImport && f.importReply != "" {
				fmt.Fprint(ch, f.importReply)
			} else if f.rejectImport {
				ch.Write(raw)
			} else {
				pair, err := tls.X509KeyPair(raw, raw)
				_, key := pem.Decode(raw)
				if err != nil || !bytes.Contains(key, []byte("-----BEGIN PRIVATE KEY-----")) || len(pair.Certificate) != 2 {
					f.mu.Unlock()
					return
				}
				inter, err := x509.ParseCertificate(pair.Certificate[1])
				if err != nil {
					f.mu.Unlock()
					return
				}
				pool := x509.NewCertPool()
				pool.AddCert(inter)
				if _, err := pair.Leaf.Verify(x509.VerifyOptions{DNSName: "switch.example.test", Roots: f.root, Intermediates: pool}); err != nil {
					f.mu.Unlock()
					return
				}
				f.entries[slot] = pair
				fmt.Fprintln(ch, "fake: checked with test-root and imported successfully.")
			}
		case line == "exit" && slot != "":
			slot, mode = "", "(config)"
		case strings.HasPrefix(line, setHTTPS) && mode == "(config)":
			p := strings.TrimPrefix(line, setHTTPS)
			if _, ok := f.entries[p]; !ok {
				f.mu.Unlock()
				return
			}
			f.running = p
			if p == previous {
				f.rolledBack = true
			}
			if f.disconnectOnBind || (f.disconnectOnRollback && p == previous) {
				f.mu.Unlock()
				return // Bind took effect, but no confirmation reached certpush.
			}
		case line == "no "+strings.TrimSpace(setHTTPS) && mode == "(config)":
			f.running = ""
		case line == "end" && mode == "(config)":
			mode = ""
		case line == "write memory" && mode == "":
			f.saves++
			if !f.rejectSave && !(f.rejectPruneSave && f.saves == 2) {
				f.startup = f.running
				if f.saveReplyLost {
					f.mu.Unlock()
					return
				}
				if f.shareAfterSave {
					f.shared = previous
				}
				fmt.Fprintln(ch, "Success")
			}
		case strings.HasPrefix(line, "no crypto pki certificate ") && mode == "(config)":
			p := strings.TrimPrefix(line, "no crypto pki certificate ")
			if f.rejectPrune || f.running == p || f.startup == p || f.shared == p {
				f.mu.Unlock()
				return
			}
			delete(f.entries, p)
		default:
			f.mu.Unlock()
			return
		}
		f.mu.Unlock()
		prompt()
	}
}

func startFake(t *testing.T, f *fakeCX) *Device {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sc := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		if c.User() == "admin" && string(pass) == "fixture-password" {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	sc.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serveConnection(conn, sc, f)
		}
	}()
	hosts := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(hosts, []byte(knownhosts.Line([]string{knownhosts.Normalize(l.Addr().String())}, signer.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{Host: l.Addr().String(), User: "admin", Password: "fixture-password", KnownHosts: hosts, TAProfile: "test-root"})
	if err != nil {
		t.Fatal(err)
	}
	d.verify = func(_ context.Context, addr, serverName string, b []byte) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.event("verify")
		expect, err := certpush.LeafFromPEM(b)
		current, ok := f.entries[f.running]
		if err != nil || !ok || !bytes.Equal(current.Certificate[0], expect.Raw) ||
			addr != d.Address() || serverName != "switch.example.test" {
			return errors.New("verification failed")
		}
		return nil
	}
	return d
}

func serveConnection(conn net.Conn, cfg *ssh.ServerConfig, f *fakeCX) {
	defer conn.Close()
	s, cs, rs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer s.Close()
	go ssh.DiscardRequests(rs)
	for c := range cs {
		if c.ChannelType() != "session" {
			c.Reject(ssh.UnknownChannelType, "session required")
			continue
		}
		ch, requests, err := c.Accept()
		if err != nil {
			continue
		}
		for req := range requests {
			switch req.Type {
			case "pty-req":
				req.Reply(true, nil)
			case "shell":
				req.Reply(true, nil)
				f.serve(ch)
			default:
				req.Reply(false, nil)
			}
		}
		ch.Close()
	}
}

func makeChain(t *testing.T) (certpush.Certificate, *x509.CertPool) {
	t.Helper()
	keys := make([]*ecdsa.PrivateKey, 3)
	certs := make([]*x509.Certificate, 3)
	now := time.Now()
	for i := range 3 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = k
		ca := i < 2
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: fmt.Sprintf("Fixture %d", i)}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature}
		p, kp := c, k
		if i > 0 {
			p, kp = certs[i-1], keys[i-1]
		}
		if ca {
			c.KeyUsage |= x509.KeyUsageCertSign
		} else {
			c.DNSNames = []string{"switch.example.test"}
		}
		der, err := x509.CreateCertificate(rand.Reader, c, p, &k.PublicKey, kp)
		if err != nil {
			t.Fatal(err)
		}
		certs[i], err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
	}
	key, err := x509.MarshalECPrivateKey(keys[2])
	if err != nil {
		t.Fatal(err)
	}
	asPEM := func(i int) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[i].Raw}) }
	roots := x509.NewCertPool()
	roots.AddCert(certs[0])
	return certpush.Certificate{CertPEM: asPEM(2), ChainPEM: asPEM(1), KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key})}, roots
}

func TestRotation(t *testing.T) {
	for _, tc := range []struct {
		name, old, shared                             string
		rejectImport, rejectSave, rejectVerify, prune bool
		importReply                                   string
		rejectPrune, rejectPruneSave, shareAfterSave  bool
	}{
		{name: "first"},
		{name: "renew", old: previous, prune: true},
		{name: "prune interrupted after save", old: previous, rejectPrune: true},
		{name: "second save refused", old: previous, prune: true, rejectPruneSave: true},
		{name: "previous certificate reused during save", old: previous, shareAfterSave: true},
		{name: "leave shared", old: previous, shared: previous},
		{name: "keep externally managed", old: "existing"},
		{name: "import rejected", old: previous, rejectImport: true},
		{name: "import denied in the success words", old: previous, rejectImport: true,
			importReply: "fake: the leaf was not checked with test-root and imported successfully.\r\n"},
		{name: "save refused", old: previous, rejectSave: true},
		{name: "restore default after failed verification", rejectVerify: true},
		{name: "restore previous after failed verification", old: previous, rejectVerify: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeCX{entries: map[string]tls.Certificate{tc.old: {}}, running: tc.old, startup: tc.old,
				shared: tc.shared, rejectImport: tc.rejectImport, importReply: tc.importReply, rejectSave: tc.rejectSave,
				rejectPrune: tc.rejectPrune, rejectPruneSave: tc.rejectPruneSave, shareAfterSave: tc.shareAfterSave}
			crt, root := makeChain(t)
			f.root = root
			d := startFake(t, f)
			if tc.rejectVerify {
				d.verify = func(context.Context, string, string, []byte) error {
					return errors.New("not served")
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := d.Install(ctx, crt)
			f.mu.Lock()
			defer f.mu.Unlock()
			if (err != nil) != (tc.rejectImport || tc.rejectSave || tc.rejectVerify || tc.rejectPrune || tc.rejectPruneSave) {
				t.Fatalf("unexpected install result: %v, events %v", err, f.events)
			}
			events := strings.Join(f.events, "\n") + "\n"
			if tc.rejectImport {
				if f.running != tc.old || strings.Contains(events, setHTTPS) || strings.Contains(events, "write memory") ||
					strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), "fixture-password") {
					t.Fatal("rejected import changed binding or exposed output")
				}
				if !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(events, "\nexit\n") || strings.Contains(events, "no crypto pki certificate") {
					t.Fatalf("unconfirmed import attempted cleanup: %q", events)
				}
				return
			}
			if tc.rejectVerify {
				if errors.Is(err, certpush.ErrOutcomeUnknown) || f.running != tc.old || f.startup != tc.old || strings.Contains(events, "write memory") ||
					!strings.Contains(err.Error(), "previous HTTPS binding restored") {
					t.Fatal("failed verification did not restore previous binding")
				}
				if len(f.entries) != 1 {
					t.Fatal("left the unused certificate on the switch")
				}
				return
			}
			if !ownedName.MatchString(f.running) || f.running == tc.old ||
				!strings.Contains(events, "verify\nend\nwrite memory\n") {
				t.Fatalf("didn't verify before saving: %q", events)
			}
			if tc.rejectSave {
				if !errors.Is(err, certpush.ErrOutcomeUnknown) || f.startup != tc.old || !strings.Contains(err.Error(), "write memory") ||
					strings.Contains(events, "no crypto pki certificate") {
					t.Fatal("unconfirmed save attempted cleanup")
				}
				return
			}
			if f.startup != f.running {
				t.Fatal("verified certificate was not saved")
			}
			if tc.rejectPrune || tc.rejectPruneSave {
				if !errors.Is(err, certpush.ErrInstallCleanupIncomplete) || errors.Is(err, certpush.ErrOutcomeUnknown) {
					t.Fatalf("saved primary binding lost its cleanup-only disposition: %v", err)
				}
			}
			_, kept := f.entries[tc.old]
			if tc.prune == kept {
				t.Fatal("unexpected preservation of previous entry")
			}
			if tc.prune && !strings.Contains(events, "write memory\nshow crypto pki application\nconfigure terminal\nno crypto pki certificate "+tc.old+"\nend\nwrite memory\n") {
				t.Fatal("cleanup did not attempt a second save in the right order")
			}
			if tc.rejectPrune && (!strings.Contains(events, "no crypto pki certificate "+tc.old) || f.saves != 1) {
				t.Fatal("interrupted prune should leave the first save intact without saving again")
			}
			if tc.shareAfterSave && strings.Contains(events, "no crypto pki certificate "+tc.old) {
				t.Fatal("prune tried to remove the newly referenced certificate")
			}
		})
	}
}

func TestUploadErrorHidesUntypedCause(t *testing.T) {
	cause := errors.New("synthetic-private-detail")
	err := uploadError(context.Background(), "arubacx: could not send certificate and key", cause)
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "could not send certificate and key") ||
		strings.Contains(err.Error(), cause.Error()) {
		t.Fatalf("want a safely wrapped write error, got %v", err)
	}
}

func TestInterruptedImportKeepsSafeCause(t *testing.T) {
	for _, explicitCancel := range []bool{false, true} {
		name, want := "connection closed", "the connection dropped"
		var cause error = io.EOF
		if explicitCancel {
			name, want, cause = "cancelled", "cancelled", context.Canceled
		}
		t.Run(name, func(t *testing.T) {
			crt, root := makeChain(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			f := &fakeCX{
				root: root, entries: map[string]tls.Certificate{previous: {}}, running: previous, startup: previous,
				interruptImport: func() {
					if explicitCancel {
						cancel()
					}
				},
			}
			err := startFake(t, f).Install(ctx, crt)
			if !errors.Is(err, cause) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "import outcome unknown") ||
				!strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "synthetic-private-detail") ||
				strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatalf("want a safely wrapped interruption, got %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			events := strings.Join(f.events, "\n")
			if f.running != previous || f.startup != previous || f.saves != 0 ||
				strings.Count(events, "import terminal ta-profile") != 1 ||
				strings.Contains(events, setHTTPS) || strings.Contains(events, "no crypto pki certificate") {
				t.Fatal("an unconfirmed import was retried or changed the HTTPS binding")
			}
		})
	}
}

func TestAmbiguousBindingLeavesStartupUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		bind       bool
	}{
		{name: "disconnect during bind", want: "HTTPS binding outcome unknown", bind: true},
		{name: "disconnect during check", want: "new HTTPS binding could not be checked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crt, root := makeChain(t)
			f := &fakeCX{
				root: root, entries: map[string]tls.Certificate{previous: {}}, running: previous, startup: previous,
				disconnectOnBind: tc.bind, disconnectOnCheck: !tc.bind,
			}
			d := startFake(t, f)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := d.Install(ctx, crt)
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), tc.want) ||
				!strings.Contains(err.Error(), "the running configuration may use the new certificate, but the startup configuration is unchanged") {
				t.Fatalf("wrong recovery guidance: %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			events := strings.Join(f.events, "\n")
			if f.startup != previous || f.running == previous || !ownedName.MatchString(f.running) ||
				strings.Contains(events, "write memory") || strings.Contains(events, "no crypto pki certificate") {
				t.Fatal("expected new running binding, unchanged startup config, and no cleanup")
			}
		})
	}
}

func TestMalformedMaterialAndSettings(t *testing.T) {
	crt, key := testcert.SelfSigned("switch.example.test")
	_, wrong := testcert.SelfSigned("switch.example.test")
	for _, c := range []certpush.Certificate{
		{CertPEM: crt, KeyPEM: wrong},
		{CertPEM: crt, ChainPEM: []byte("invalid"), KeyPEM: key},
		{CertPEM: crt, KeyPEM: append(bytes.Clone(key), []byte("unexpected")...)},
	} {
		if _, _, err := payload(c); err == nil {
			t.Fatal("accepted malformed upload")
		}
	}
	if _, err := New(Config{Host: "switch.example.test", User: "admin", Password: "fixture", TAProfile: "test-root\rshow"}); err == nil {
		t.Fatal("accepted command delimiters in profile")
	}
}

func TestConsoleCancellation(t *testing.T) {
	f := &fakeCX{stall: true}
	d := startFake(t, f)
	crt, _ := makeChain(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	ch := make(chan error, 1)
	go func() { ch <- d.Install(ctx, crt) }()
	select {
	case err := <-ch:
		if err == nil || ctx.Err() == nil || !strings.Contains(err.Error(), "disable pagination") {
			t.Fatalf("unexpected cancellation result: %v (%v)", err, ctx.Err())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancelled context did not close stalled SSH console")
	}
}

func TestConfigFromEnv(t *testing.T) {
	for _, k := range []string{"HOST", "USER", "KEY_FILE", "PASSWORD", "KNOWN_HOSTS", "TA_PROFILE", "HTTPS_ADDR"} {
		t.Setenv("CERTPUSH_ARUBACX_"+k, "")
	}
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "CERTPUSH_ARUBACX_TA_PROFILE") {
		t.Fatal("missing trust anchor not reported")
	}
	t.Setenv("CERTPUSH_ARUBACX_HOST", "switch.example.test:2222")
	t.Setenv("CERTPUSH_ARUBACX_USER", "admin")
	t.Setenv("CERTPUSH_ARUBACX_TA_PROFILE", "test-root")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("missing credentials accepted")
	}
	t.Setenv("CERTPUSH_ARUBACX_KEY_FILE", "fixture-key")
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil || d.Address() != "switch.example.test:443" || d.Name() != "arubacx" {
		t.Fatalf("unexpected device: %v", err)
	}
	cfg.HTTPSAddr = "no-port"
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted invalid HTTPS address")
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("accepted empty config")
	}
}

func TestUntrustedSSHHostKey(t *testing.T) {
	d := startFake(t, &fakeCX{})
	empty := filepath.Join(t.TempDir(), "empty_known_hosts")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	d.ssh.KnownHosts = empty
	crt, _ := makeChain(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.Install(ctx, crt); err == nil || !strings.Contains(err.Error(), "SSH connection") {
		t.Fatalf("unknown host key was not rejected: %v", err)
	}
}

func TestApplicationRowsMustBeUnambiguous(t *testing.T) {
	for _, table := range []string{
		"https-server not anything else local-cert",
		"",
		"https-server",
		"https-server test valid\nhttps-server other valid",
		"syslog-client local-cert valid",
	} {
		if _, _, err := readApplicationTable(table); err == nil {
			t.Fatal("ambiguous status accepted")
		}
	}
}

func TestImported(t *testing.T) {
	const yes = " with test-root and imported successfully"
	for _, c := range []struct {
		reply string
		want  bool
	}{
		{"fake: leaf checked" + yes, true},
		{"No certificate errors\nfake: leaf checked" + yes, true},
		{"fake: leaf checked" + yes + "\nError: import failed", false},
		{"fake: certificate rejected\nfake: leaf checked" + yes, false},
		{"fake: leaf checked" + yes + "\nfake: leaf checked" + yes, false},
		{"fake: not checked" + yes + "\nfake: leaf checked" + yes, false},
		{"fake: leaf checked" + yes + ".\r", true},
		{"-----END PRIVATE KEY-----\r\nfake: leaf checked" + yes + ".\r\n", true},
		{"fake: nothing noted, leaf checked" + yes, true},
		{"", false},
		{"fake: imported successfully", false},
		{"fake: leaf not checked" + yes, false},
		{"fake: leaf wasn't checked" + yes, false},
		{"fake: leaf could NOT be checked" + yes, false},
		{"fake: failed: leaf checked" + yes, false},
		{"fake: leaf checked" + yes + ": no", false},
		{"fake: leaf checked with other-root and imported successfully", false},
		{"fake: leaf checked with test-root, not imported successfully", false},
	} {
		if got := imported(c.reply, "test-root"); got != c.want {
			t.Errorf("%q: got %v", c.reply, got)
		}
	}
}

// A binding that somebody made while certpush looked at the served
// certificate is not taken back.
func TestRollbackLeavesAnotherChange(t *testing.T) {
	const old, theirs = previous, "existing"
	f := &fakeCX{entries: map[string]tls.Certificate{old: {}, theirs: {}}, running: old, startup: old}
	crt, root := makeChain(t)
	f.root = root
	d := startFake(t, f)
	d.verify = func(context.Context, string, string, []byte) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.running = theirs
		return errors.New("not served")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := d.Install(ctx, crt)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "somebody else changed the HTTPS binding") {
		t.Fatalf("got %v", err)
	}
	if f.running != theirs || f.startup != old || len(f.entries) != 3 || strings.Contains(strings.Join(f.events, "\n"), "no crypto pki certificate") {
		t.Fatalf("running %s, startup %s, %d entries", f.running, f.startup, len(f.entries))
	}
}
