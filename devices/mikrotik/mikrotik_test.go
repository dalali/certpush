package mikrotik

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

const stamp = "certpush-20270210-000000"

var fixtureLeaf, fixtureKey = testcert.SelfSigned("router.example.test")
var leafPEM = string(fixtureLeaf)
var keyPEM = string(fixtureKey)

// router is a fake RouterOS console: it prints the import summary the
// RouterOS manual shows, and remembers which certificate each service uses.
func router(srv *sshxtest.Server, override func(cmd string) (string, bool)) {
	svc := map[string]string{}
	currentFP, currentCN := "", ""
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, " name=") {
			if b, ok := srv.File(importStage(cmd) + ".crt"); ok {
				block, _ := pem.Decode(b)
				if block != nil {
					sum := sha256.Sum256(block.Bytes)
					currentFP = hex.EncodeToString(sum[:])
					if parsed, e := x509.ParseCertificate(block.Bytes); e == nil {
						currentCN = parsed.Subject.CommonName
					}
				}
			}
		}
		if override != nil {
			if out, ok := override(cmd); ok {
				return out, 0
			}
		}
		switch {
		case cmd == collisionInventoryCmd:
			if currentFP != "" {
				return fixtureCollisionInventory(currentFP, currentCN), 0
			}
			return fixtureCollisionInventory(), 0
		case strings.HasPrefix(cmd, ":put [:len [/certificate find where name="):
			return "1\n", 0
		case strings.Contains(cmd, leafClean):
			return leafClean + "\n", 0
		case strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, ".key"):
			return "     certificates-imported: 0\n     private-keys-imported: 1\n            files-imported: 1\n       decryption-failures: 0\n  keys-with-no-certificate: 0\n", 0
		case strings.HasPrefix(cmd, "/certificate import"):
			return "     certificates-imported: 1\n     private-keys-imported: 0\n            files-imported: 1\n       decryption-failures: 0\n  keys-with-no-certificate: 0\n", 0
		case strings.Contains(cmd, "/file remove $id"):
			return stagingClean + "\n", 0
		case strings.HasPrefix(cmd, "/ip service set "):
			f := strings.Fields(cmd)
			svc[f[3]] = strings.TrimPrefix(f[4], "certificate=")
		case strings.HasPrefix(cmd, ":put [/certificate get") && strings.HasSuffix(cmd, "private-key]"):
			return "true\n", 0
		case strings.HasPrefix(cmd, ":put [/ip service get"):
			for name, c := range svc {
				if strings.Contains(cmd, `"`+name+`"`) {
					return c + "\n", 0
				}
			}
			return "none\n", 0
		}
		return "", 0
	}
}

func newDev(t *testing.T, srv *sshxtest.Server, apiSSL bool) *Device {
	t.Helper()
	d, err := New(Config{SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}, APISSL: apiSSL,
		now: func() time.Time { return time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func importStage(cmd string) string {
	arg, ok := strings.CutPrefix(cmd, "/certificate import file-name=")
	if !ok {
		return ""
	}
	file, _, _ := strings.Cut(arg, " ")
	return strings.TrimSuffix(file, ".crt")
}

func testStage(t *testing.T, srv *sshxtest.Server) string {
	t.Helper()
	e := srv.Execs()
	if len(e) == 0 {
		t.Fatal("missing staged certificate import")
	}
	stage := ""
	for _, exec := range e {
		if stage = importStage(exec.Cmd); stage != "" {
			break
		}
	}
	if !strings.HasPrefix(stage, stamp+"-") {
		t.Fatal("missing per-operation staging name")
	}
	return stage
}

func TestInstall(t *testing.T) {
	_, intermediate, _ := testcert.Issued(false, "fixture.example.test")
	interPEM := string(intermediate)
	srv := sshxtest.Start(t)
	router(srv, nil)
	d := newDev(t, srv, true)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM + interPEM), KeyPEM: []byte(keyPEM)}); err != nil {
		t.Fatal(err)
	}
	stage := testStage(t, srv)
	if b, _ := srv.File(stage + ".key"); string(b) != keyPEM {
		t.Fatal("key upload did not match the synthetic fixture")
	}
	// The leaf is alone in the named file; the intermediates go in a second file.
	if b, _ := srv.File(stage + ".crt"); string(b) != leafPEM {
		t.Fatalf("leaf upload %q", b)
	}
	if b, _ := srv.File(stage + "-chain.crt"); string(b) != interPEM {
		t.Fatalf("chain upload %q", b)
	}
	var cmds []string
	for _, e := range srv.Execs() {
		cmds = append(cmds, e.Cmd)
	}
	want := []string{
		collisionInventoryCmd,
		`/certificate import file-name=` + stage + `.crt passphrase="" name=` + stage,
		ownedLeafLookup(stage, fixtureFingerprint()),
		`/certificate import file-name=` + stage + `.key passphrase=""`,
		`/certificate import file-name=` + stage + `-chain.crt passphrase=""`,
		`:put [/certificate get [find where name="` + stage + `"] private-key]`,
		ownedLeafLookup(stage, fixtureFingerprint()),
		collisionInventoryCmd,
		`/ip service set www-ssl certificate=` + stage,
		`:put [/ip service get [find where name="www-ssl"] certificate]`,
		ownedLeafLookup(stage, fixtureFingerprint()),
		`/ip service set api-ssl certificate=` + stage,
		`:put [/ip service get [find where name="api-ssl"] certificate]`,
		ownedLeafLookup(stage, fixtureFingerprint()),
		stagingCleanupCmd([]string{stage + ".crt", stage + ".key", stage + "-chain.crt"}),
	}
	if strings.Join(cmds, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commands:\n%s", strings.Join(cmds, "\n"))
	}
}

func TestInstallLeafOnly(t *testing.T) {
	srv := sshxtest.Start(t)
	router(srv, nil)
	d := newDev(t, srv, false)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.File(testStage(t, srv) + "-chain.crt"); ok {
		t.Fatal("chain file uploaded for a leaf without intermediates")
	}
	for _, e := range srv.Execs() {
		if strings.Contains(e.Cmd, "api-ssl") || strings.Contains(e.Cmd, "-chain") {
			t.Fatalf("unexpected command %q", e.Cmd)
		}
	}
}

func TestFailures(t *testing.T) {
	old := keyWait
	keyWait = time.Second
	t.Cleanup(func() { keyWait = old })
	cases := map[string]func(cmd string) (string, bool){
		"console failure": func(cmd string) (string, bool) {
			return "failure: fake: file missing\n", strings.Contains(cmd, "import")
		},
		// RouterOS skips a certificate it already holds.
		"nothing imported": func(cmd string) (string, bool) {
			return "certificates-imported: 0\nprivate-keys-imported: 0\nfiles-imported: 1\n", strings.Contains(cmd, ".crt passphrase=\"\" name=")
		},
		"key does not match": func(cmd string) (string, bool) {
			return "certificates-imported: 0\nprivate-keys-imported: 0\nfiles-imported: 1\ndecryption-failures: 0\nkeys-with-no-certificate: 1\n", strings.Contains(cmd, ".key")
		},
		"bad value": func(cmd string) (string, bool) {
			return "input does not match any value (fake: unknown certificate)\n", strings.HasPrefix(cmd, "/ip service set")
		},
		"service not switched": func(cmd string) (string, bool) {
			return "old-cert\n", strings.HasPrefix(cmd, ":put [/ip service")
		},
		"key never attached": func(cmd string) (string, bool) {
			return "false\n", strings.HasSuffix(cmd, "private-key]")
		},
	}
	for name, override := range cases {
		t.Run(name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			router(srv, override)
			d := newDev(t, srv, false)
			if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)}); err == nil {
				t.Fatal("expected failure")
			}
			for _, e := range srv.Execs() {
				if strings.Contains(e.Cmd, "/certificate remove") && !strings.Contains(e.Cmd, leafClean) {
					t.Fatal("old certificates removed after a failed install")
				}
			}
		})
	}
}

func TestNamePrefix(t *testing.T) {
	for _, p := range []string{"a.b", "x y", "a$b", `a"b`, "a^b"} {
		if _, err := New(Config{SSH: sshx.Config{Host: "r", User: "u"}, NamePrefix: p}); err == nil {
			t.Errorf("prefix %q accepted", p)
		}
	}
	if _, err := New(Config{SSH: sshx.Config{Host: "r", User: "u"}, NamePrefix: "le_web-1"}); err != nil {
		t.Error(err)
	}
}

// A re-run after a run that imported the certificate and then failed finds
// that certificate by its fingerprint and goes on with it.
func TestReinstallFindsImportedCertificate(t *testing.T) {
	leaf, key := testcert.SelfSigned("router.example.test")
	b, _ := pem.Decode(leaf)
	sum := sha256.Sum256(b.Bytes)
	byPrint := `[find where fingerprint="` + hex.EncodeToString(sum[:]) + `"]`
	const earlier = "certpush-20270201-000000"
	for _, hasKey := range []bool{true, false} {
		srv := sshxtest.Start(t)
		router(srv, func(cmd string) (string, bool) {
			switch {
			case cmd == collisionInventoryCmd:
				return fixtureCollisionInventory(hex.EncodeToString(sum[:]), "router.example.test"), true
			case strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, " name="):
				return "certificates-imported: 0\nprivate-keys-imported: 0\nfiles-imported: 1\n", true
			case cmd == ":put [/certificate get "+byPrint+" name]":
				return earlier + "\n", true
			case cmd == ":put [/certificate get "+byPrint+" private-key]":
				return fmt.Sprint(hasKey) + "\n", true
			}
			return "", false
		})
		d := newDev(t, srv, false)
		if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
			t.Fatalf("hasKey=%v: %v", hasKey, err)
		}
		var keyImport, switched, cleaned bool
		for _, e := range srv.Execs() {
			keyImport = keyImport || strings.HasPrefix(e.Cmd, "/certificate import") && strings.Contains(e.Cmd, ".key ")
			switched = switched || e.Cmd == "/ip service set www-ssl certificate="+earlier
			cleaned = cleaned || strings.Contains(e.Cmd, "/certificate remove")
		}
		if keyImport == hasKey || !switched || cleaned {
			t.Fatalf("hasKey=%v: key import %v, switched %v, cleaned %v", hasKey, keyImport, switched, cleaned)
		}
	}
}

// A key the router didn't import stops the run before any service changes.
func TestKeyNotImportedStops(t *testing.T) {
	srv := sshxtest.Start(t)
	router(srv, func(cmd string) (string, bool) {
		return "certificates-imported: 0\nprivate-keys-imported: 0\nfiles-imported: 1\n", strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, ".key ")
	})
	d := newDev(t, srv, false)
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)})
	if err == nil || !strings.Contains(err.Error(), "did not import the private key") {
		t.Fatalf("got %v", err)
	}
	for _, e := range srv.Execs() {
		if strings.HasPrefix(e.Cmd, "/ip service set") {
			t.Fatal("a service changed after the key wasn't imported")
		}
	}
}

// An import that prints no count isn't taken for a success: the service
// binding is never changed then.
func TestImportWithoutCountsStopsBeforeBinding(t *testing.T) {
	for name, file := range map[string]string{"certificate": ".crt", "key": ".key"} {
		t.Run(name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			router(srv, func(cmd string) (string, bool) {
				if strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, file+" ") {
					return "fake: done\n", true
				}
				return "", false
			})
			d := newDev(t, srv, false)
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)})
			if err == nil || !strings.Contains(err.Error(), "-imported count, so it isn't confirmed") {
				t.Fatalf("got %v", err)
			}
			for _, e := range srv.Execs() {
				if strings.HasPrefix(e.Cmd, "/ip service set") {
					t.Fatalf("the binding was changed: %s", e.Cmd)
				}
			}
		})
	}
}

// The count names come from the RouterOS Certificates guide:
// https://manual.mikrotik.com/docs/authentication-authorization-accounting/certificates/
// The extra line is synthetic and must not be echoed into diagnostics.
func TestImportCountErrorsOmitConsoleText(t *testing.T) {
	const marker = "fake private diagnostic"
	for _, tc := range []struct{ name, file, summary, want string }{
		{"missing leaf count", ".crt", "", "missing certificates-imported count"},
		{"missing key count", ".key", "", "missing private-keys-imported count"},
		{"zero leaves", ".crt", "certificates-imported: 0\n", "certificates-imported: 0"},
		{"zero keys", ".key", "private-keys-imported: 0\n", "private-keys-imported: 0"},
		{"decryption", ".key", "decryption-failures: 2\n", "decryption-failures: 2"},
		{"unmatched key", ".key", "keys-with-no-certificate: 1\n", "keys-with-no-certificate: 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			router(srv, func(cmd string) (string, bool) {
				return tc.summary + marker + "\n", strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, tc.file+" ")
			})
			d := newDev(t, srv, false)
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)})
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), marker) {
				t.Fatalf("want only a safe diagnostic containing %q, got %v", tc.want, err)
			}
			for _, e := range srv.Execs() {
				if strings.HasPrefix(e.Cmd, "/ip service set") {
					t.Fatal("the service changed after an unconfirmed import")
				}
			}
		})
	}
}

func TestChainImportRequiresCountOrExactFingerprintReadback(t *testing.T) {
	leaf, intermediate, key := testcert.Issued(false, "fixture.example.test")
	_, next, _ := testcert.Issued(false, "fixture2.example.test")
	chain := append(append([]byte(nil), intermediate...), next...)
	fingerprints, err := chainFingerprints(chain)
	if err != nil || len(fingerprints) != 2 {
		t.Fatalf("fixture fingerprints unavailable: %v", err)
	}
	for _, tc := range []struct {
		name, summary, want string
		readbacks           int
		lookupReply         string
	}{
		{name: "full count", summary: "certificates-imported: 2"},
		{name: "none newly imported", summary: "certificates-imported: 0", readbacks: 2},
		{name: "partial already present", summary: "certificates-imported: 1", readbacks: 2},
		{name: "missing summary with all present", summary: "fixture unknown output", readbacks: 2},
		{name: "missing intermediate", summary: "certificates-imported: 1", readbacks: 2, lookupReply: "failure: fixture private marker", want: "could not confirm certificate 2"},
		{name: "ambiguous readback", summary: "certificates-imported: 0", readbacks: 2, lookupReply: "fixture private marker\nfixture private marker", want: "could not confirm certificate 2"},
		{name: "ambiguous count", summary: "certificates-imported: 2\ncertificates-imported: 1", want: "ambiguous certificate chain import count"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			router(srv, func(cmd string) (string, bool) {
				if strings.HasPrefix(cmd, "/certificate import ") && strings.Contains(cmd, "-chain.crt") {
					return tc.summary + "\n", true
				}
				for i, fp := range fingerprints {
					if cmd == `:put [/certificate get `+findFingerprint(fp)+` fingerprint]` {
						if i == 1 && tc.lookupReply != "" {
							return tc.lookupReply + "\n", true
						}
						return fp + "\n", true
					}
				}
				return "", false
			})
			d := newDev(t, srv, true)
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key})
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "fixture private marker")) {
				t.Fatalf("unexpected chain outcome: %v", err)
			}
			var readbacks, bindings, cleanups, staging int
			for _, x := range srv.Execs() {
				switch {
				case strings.HasSuffix(x.Cmd, " fingerprint]"):
					readbacks++
				case strings.HasPrefix(x.Cmd, "/ip service set "):
					bindings++
				case strings.Contains(x.Cmd, "/certificate remove"):
					cleanups++
				case strings.Contains(x.Cmd, "/file remove $id"):
					staging++
				}
			}
			if readbacks != tc.readbacks || staging != 1 || cleanups != 0 || (bindings == 2) != (tc.want == "") || tc.want != "" && bindings != 0 {
				t.Fatalf("wrong boundary: readbacks=%d bindings=%d cert cleanup=%d staging=%d", readbacks, bindings, cleanups, staging)
			}
		})
	}
}

func TestInvalidChainStopsBeforeAnyRouterCommand(t *testing.T) {
	leaf, intermediate, key := testcert.Issued(false, "fixture.example.test")
	for _, tc := range []struct {
		name  string
		chain []byte
	}{
		{name: "private key instead of certificate", chain: key},
		{name: "valid intermediate then malformed certificate", chain: append(append([]byte(nil), intermediate...), []byte("-----BEGIN CERTIFICATE-----\nfixture private marker\n")...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			var commands atomic.Int32
			// Execs excludes SCP; observe both before the fixture handles them.
			srv.HoldExec = func(string) <-chan struct{} {
				commands.Add(1)
				return nil
			}
			d := newDev(t, srv, true)
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: tc.chain, KeyPEM: key})
			const safe = "mikrotik: certificate chain contains invalid PEM or X.509"
			if err == nil || err.Error() != safe || commands.Load() != 0 {
				t.Fatalf("expected fixed preflight error and no staged upload or router commands; got error=%v, commands=%d", err, commands.Load())
			}
		})
	}
}

func fixtureFingerprint() string {
	b, _ := pem.Decode([]byte(leafPEM))
	sum := sha256.Sum256(b.Bytes)
	return hex.EncodeToString(sum[:])
}
