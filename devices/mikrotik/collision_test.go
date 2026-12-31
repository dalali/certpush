package mikrotik

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

func fixtureCollisionInventory(rows ...string) string {
	if len(rows)%2 != 0 {
		panic("fingerprint and common name pairs required")
	}
	var s strings.Builder
	fmt.Fprintf(&s, "certpush-cert-count:%d\n", len(rows)/2)
	for i := 0; i < len(rows); i += 2 {
		fmt.Fprintf(&s, "certpush-cert:%s:%d:%s\n", rows[i], len(rows[i+1]), hex.EncodeToString([]byte(rows[i+1])))
	}
	return s.String() + "certpush-cert-end\n"
}

func collisionFixture(t *testing.T, cn string, ski bool) (certpush.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		DNSNames: []string{"fixture.example.test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ski {
		tmpl.SubjectKeyId = []byte{1, 2, 3}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(der)
	return certpush.Certificate{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}),
	}, hex.EncodeToString(fp[:])
}

func TestCollisionPreflightBeforeSCP(t *testing.T) {
	for _, cn := range []string{"router.example.test", "", "RoUtEr.Example.Test", "literal:$\"\n✓"} {
		t.Run(cn, func(t *testing.T) {
			leaf, _ := collisionFixture(t, cn, false)
			srv := sshxtest.Start(t)
			srv.RefuseSCP = "fixture: upload must not occur"
			var commands atomic.Int32
			srv.HoldExec = func(string) <-chan struct{} { commands.Add(1); return nil }
			conflict := strings.Repeat("a", 64)
			router(srv, func(cmd string) (string, bool) {
				if cmd == collisionInventoryCmd {
					return fixtureCollisionInventory(conflict, strings.ToLower(cn)), true
				}
				return "", false
			})
			err := newDev(t, srv, false).Install(t.Context(), leaf)
			if err == nil || !strings.Contains(err.Error(), conflict) || !strings.Contains(err.Error(), "same common name") ||
				!strings.Contains(err.Error(), `/certificate print detail where fingerprint="`+conflict+`"`) ||
				!strings.Contains(err.Error(), "no certificate changes were made by this attempt") ||
				!strings.Contains(err.Error(), "only if safe") || strings.Contains(err.Error(), "upload must not occur") ||
				(cn != "" && strings.Contains(err.Error(), cn)) {
				t.Fatalf("unexpected collision result: %v", err)
			}
			cmds := srv.Execs()
			if len(cmds) != 1 || cmds[0].Cmd != collisionInventoryCmd || commands.Load() != 1 {
				t.Fatal("collision did not stop before first change")
			}
		})
	}
}

func TestCollisionInventoryStrict(t *testing.T) {
	fp := strings.Repeat("a", 64)
	old := strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, out       string
		requireLeaf, ok bool
	}{
		{"empty", fixtureCollisionInventory(), false, true},
		{"exact repeat", fixtureCollisionInventory(fp, "router"), true, true},
		{"other common name", fixtureCollisionInventory(old, "other", fp, "router"), true, true},
		{"collision", fixtureCollisionInventory(old, "router", fp, "router"), true, false},
		{"missing confirmed leaf", fixtureCollisionInventory(old, "other"), true, false},
		{"mismatched exact leaf common name", fixtureCollisionInventory(fp, "other"), true, false},
		{"truncated encoded common name", "certpush-cert-count:1\ncertpush-cert:" + fp + ":2:61\ncertpush-cert-end\n", false, false},
		{"duplicate", fixtureCollisionInventory(fp, "router", fp, "router"), false, false},
		{"truncated", "certpush-cert-count:1\ncertpush-cert-end\n", false, false},
		{"missing terminator", "certpush-cert-count:0\n", false, false},
		{"malformed fingerprint", fixtureCollisionInventory("raw-private-fixture", "router"), false, false},
		{"malformed common name", "certpush-cert-count:1\ncertpush-cert:" + fp + ":2:xyz\ncertpush-cert-end\n", false, false},
		{"same-name unsigned template", fixtureCollisionInventory("", "router"), false, true},
		{"unrelated unsigned template", fixtureCollisionInventory("", "other"), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkCollisionInventory(tc.out, "router", fp, tc.requireLeaf)
			if (err == nil) != tc.ok || (err != nil && strings.Contains(err.Error(), "raw-private-fixture")) {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestCollisionAfterImportDoesNotActivate(t *testing.T) {
	for _, failCleanup := range []bool{false, true} {
		t.Run(fmt.Sprint(failCleanup), func(t *testing.T) {
			leaf, fp := collisionFixture(t, "router.example.test", false)
			srv := sshxtest.Start(t)
			calls := 0
			conflict := strings.Repeat("a", 64)
			router(srv, func(cmd string) (string, bool) {
				if cmd == collisionInventoryCmd {
					calls++
					if calls == 1 {
						return fixtureCollisionInventory(), true
					}
					return fixtureCollisionInventory(fp, "router.example.test", conflict, "router.example.test"), true
				}
				if failCleanup && strings.Contains(cmd, "/file remove $id") {
					return "", true
				}
				return "", false
			})
			err := newDev(t, srv, false).Install(t.Context(), leaf)
			safe := devmsg.Safe(err)
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || calls != 2 ||
				!strings.Contains(safe, "activation was not attempted") ||
				!strings.Contains(safe, `/certificate print detail where fingerprint="`+conflict+`"`) ||
				strings.Contains(safe, "no certificate changes were made") ||
				strings.Contains(safe, "router.example.test") ||
				strings.Contains(safe, "staging cleanup not confirmed") != failCleanup {
				t.Fatalf("unexpected post-import collision result: %v (safe: %s)", err, safe)
			}
			for _, ex := range srv.Execs() {
				if strings.HasPrefix(ex.Cmd, "/ip service set") || strings.Contains(ex.Cmd, "/certificate remove") {
					t.Fatal("activated or deleted certificate after collision appeared")
				}
			}
		})
	}
}

func TestSKIBypassesCollisionGuardButRetainsHistory(t *testing.T) {
	leaf, _ := collisionFixture(t, "router.example.test", true)
	srv := sshxtest.Start(t)
	router(srv, func(cmd string) (string, bool) {
		if cmd == collisionInventoryCmd {
			t.Error("SKI-present candidate unexpectedly used no-SKI guard")
			return fixtureCollisionInventory(strings.Repeat("a", 64), "router.example.test"), true
		}
		return "", false
	})
	if err := newDev(t, srv, false).Install(t.Context(), leaf); err != nil {
		t.Fatal(err)
	}
	for _, ex := range srv.Execs() {
		if strings.Contains(ex.Cmd, "/certificate remove") {
			t.Fatal("historical certificate was deleted")
		}
	}
}

func TestNoSKIChainCollisionDoesNotDial(t *testing.T) {
	leaf, _ := collisionFixture(t, "same.example.test", false)
	chain, _ := collisionFixture(t, "same.example.test", true)
	leaf.ChainPEM = chain.CertPEM
	srv := sshxtest.Start(t)
	srv.RefuseSCP = "fixture: upload must not occur"
	err := newDev(t, srv, false).Install(t.Context(), leaf)
	if err == nil || !strings.Contains(err.Error(), "shares its common name with a chain certificate") || len(srv.Execs()) != 0 {
		t.Fatalf("prospective chain collision not stopped safely: %v", err)
	}
}

func TestUnsignedTemplateDoesNotBlockNoSKIInstall(t *testing.T) {
	leaf, fp := collisionFixture(t, "router.example.test", false)
	srv := sshxtest.Start(t)
	calls := 0
	router(srv, func(cmd string) (string, bool) {
		if cmd == collisionInventoryCmd {
			calls++
			if calls == 1 {
				return fixtureCollisionInventory("", "router.example.test"), true
			}
			return fixtureCollisionInventory("", "router.example.test", fp, "router.example.test"), true
		}
		return "", false
	})
	if err := newDev(t, srv, false).Install(t.Context(), leaf); err != nil || calls != 2 {
		t.Fatalf("unsigned template must not block or be removed: %v", err)
	}
	for _, ex := range srv.Execs() {
		if strings.Contains(ex.Cmd, "/certificate remove") {
			t.Fatal("removed a historical template")
		}
	}
}
