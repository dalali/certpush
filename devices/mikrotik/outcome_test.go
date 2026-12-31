package mikrotik

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"golang.org/x/crypto/ssh"
)

func assertNoRemoteError(t *testing.T, e error) {
	t.Helper()
	if e == nil {
		return
	}
	if strings.Contains(e.Error(), "fixture-private-router-text") || strings.Contains(e.Error(), "file-name=") {
		t.Fatalf("raw command or device text retained: %v", e)
	}
	switch c := e.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range c.Unwrap() {
			assertNoRemoteError(t, child)
		}
	case interface{ Unwrap() error }:
		assertNoRemoteError(t, c.Unwrap())
	}
}

func TestRouterOSMutationOutcomeMatrix(t *testing.T) {
	for _, tc := range []struct {
		name, where, reply        string
		unknown, refused, cleanup bool
	}{
		{"whitespace duplicate leaf count", "leaf", "certificates-imported: 1\ncertificates-imported : 0\n", true, false, false},
		{"signed counter", "leaf", "certificates-imported: +1\n", true, false, false},
		{"leaf semantic refusal uncertain", "leaf", "no such item fixture-private-router-text\n", true, false, false},
		{"single service semantic refusal uncertain", "www-set", "invalid value fixture-private-router-text\n", true, false, false},
		{"zero import counters cannot prove service refusal", "www-set", "certificates-imported: 0\nprivate-keys-imported: 0\ninvalid value fixture-private-router-text\n", true, false, false},
		{"duplicate leaf count", "leaf", "certificates-imported: 1\nCERTIFICATES-IMPORTED: 0\n", true, false, false},
		{"key unexpectedly imports certificate", "key", "certificates-imported: 1\nprivate-keys-imported: 1\n", true, false, false},
		{"positive count contradicts refusal", "key", "certificates-imported: 0\nprivate-keys-imported: 1\nkeys-with-no-certificate: 1\n", true, false, false},
		{"explicit zero-key refusal", "key", "certificates-imported: 0\nprivate-keys-imported: 0\nkeys-with-no-certificate: 1\n", false, true, false},
		{"ambiguous generic console failure", "leaf", "failure: fixture-private-router-text\n", true, false, false},
		{"complete pre-execution syntax refusal", "leaf", "syntax error fixture-private-router-text\n", false, true, false},
		{"oversized leaf response", "leaf", strings.Repeat(" ", commandOutputLimit+1), true, false, false},
		{"unconfirmed imported identity", "identity", "0\n", true, false, false},
		{"unconfirmed service binding", "www-read", "fixture-private-router-text\n", true, false, false},
		{"partial activation then api refusal", "api-set", "input does not match any value fixture-private-router-text\n", true, false, false},
		{"staging removal missing receipt", "staging", "", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			router(srv, func(cmd string) (string, bool) {
				if tc.where == "identity" && strings.Contains(cmd, leafClean) {
					// A missing exact object cannot produce a confirmed
					// conditional removal receipt either.
					return "", true
				}
				step := ""
				switch {
				case strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, " name="):
					step = "leaf"
				case strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, ".key "):
					step = "key"
				case strings.HasPrefix(cmd, ":put [:len [/certificate find where name="):
					step = "identity"
				case strings.HasPrefix(cmd, "/ip service set www-ssl "):
					step = "www-set"
				case cmd == `:put [/ip service get [find where name="www-ssl"] certificate]`:
					step = "www-read"
				case strings.HasPrefix(cmd, "/ip service set api-ssl "):
					step = "api-set"
				case strings.Contains(cmd, "/file remove $id"):
					step = "staging"
				}
				return tc.reply, step == tc.where
			})
			d := newDev(t, srv, true)
			e := d.Install(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)})
			var refusal interface{ DeviceRefused() }
			if e == nil || errors.Is(e, certpush.ErrOutcomeUnknown) != tc.unknown || errors.Is(e, certpush.ErrInstallCleanupIncomplete) != tc.cleanup || errors.As(e, &refusal) != tc.refused {
				t.Fatalf("wrong outcome: %v", e)
			}
			assertNoRemoteError(t, e)
			for _, ex := range srv.Execs() {
				if strings.Contains(ex.Cmd, "/certificate remove") && !strings.Contains(ex.Cmd, leafClean) {
					t.Fatal("historical certificate removal is prohibited")
				}
				if tc.where == "leaf" || tc.where == "key" || tc.where == "identity" {
					if strings.HasPrefix(ex.Cmd, "/ip service set ") {
						t.Fatal("changed service after unconfirmed staging")
					}
				}
				if (tc.where == "www-read" || tc.where == "www-set") && strings.HasPrefix(ex.Cmd, "/ip service set api-ssl") {
					t.Fatal("changed API binding after uncertain first binding")
				}
			}
		})
	}
}

func TestLostRouterOSBindingDoesNotReplay(t *testing.T) {
	srv := sshxtest.Start(t)
	d := newDev(t, srv, true)
	var first atomic.Pointer[ssh.Client]
	var dials int
	open := func(ctx context.Context, cfg sshx.Config) (*ssh.Client, error) {
		dials++
		c, e := sshx.Dial(ctx, cfg)
		if e == nil && dials == 1 {
			first.Store(c)
		}
		return c, e
	}
	router(srv, func(cmd string) (string, bool) {
		if strings.HasPrefix(cmd, "/ip service set www-ssl") {
			_ = first.Load().Close()
			return "fixture-private-router-text", true
		}
		return "", false
	})
	e := d.install(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)}, open)
	if !errors.Is(e, certpush.ErrOutcomeUnknown) {
		t.Fatalf("lost binding was not classified unknown: %v", e)
	}
	assertNoRemoteError(t, e)
	binding := 0
	for _, ex := range srv.Execs() {
		if strings.HasPrefix(ex.Cmd, "/ip service set www-ssl") {
			binding++
		}
		if strings.HasPrefix(ex.Cmd, "/ip service set api-ssl") || strings.Contains(ex.Cmd, "/certificate remove") {
			t.Fatal("continued mutations after lost binding")
		}
	}
	if binding != 1 {
		t.Fatalf("binding count %d", binding)
	}
	n := len(srv.Execs())
	e = d.install(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)}, open)
	if !errors.Is(e, certpush.ErrOutcomeUnknown) || len(srv.Execs()) != n || dials != 2 {
		t.Fatal("same instance replayed an unresolved install")
	}
}

func TestStagingCleanupCauseDoesNotOverridePrimaryOutcome(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		srv := sshxtest.Start(t)
		d := newDev(t, srv, false)
		router(srv, func(cmd string) (string, bool) {
			if explicit && strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, " name=") {
				return "syntax error fixture-private-router-text\n", true
			}
			return "", false
		})
		dials := 0
		open := func(ctx context.Context, cfg sshx.Config) (*ssh.Client, error) {
			dials++
			if dials == 2 {
				return nil, errors.Join(context.DeadlineExceeded, errors.New("fixture-private-router-text"))
			}
			return sshx.Dial(ctx, cfg)
		}
		e := d.install(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)}, open)
		var refusal interface{ DeviceRefused() }
		if e == nil || !errors.Is(e, context.DeadlineExceeded) || errors.Is(e, certpush.ErrOutcomeUnknown) || errors.As(e, &refusal) != explicit || errors.Is(e, certpush.ErrInstallCleanupIncomplete) == explicit {
			t.Fatalf("wrong cleanup classification: %v", e)
		}
		assertNoRemoteError(t, e)
	}
}

func TestCleanupFailureKeepsExactSafeFileWarning(t *testing.T) {
	srv := sshxtest.Start(t)
	router(srv, func(cmd string) (string, bool) {
		if strings.Contains(cmd, "/file remove $id") {
			return "", true
		}
		return "", false
	})
	d := newDev(t, srv, false)
	e := d.Install(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)})
	stage := testStage(t, srv)
	if !errors.Is(e, certpush.ErrInstallCleanupIncomplete) || errors.Is(e, certpush.ErrOutcomeUnknown) || !strings.Contains(devmsg.Safe(e), stage+".key") {
		t.Fatalf("lost exact safe cleanup instructions: %v", e)
	}
}
