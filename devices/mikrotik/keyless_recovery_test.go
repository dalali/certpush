package mikrotik

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
)

func fixturePair() certpush.Certificate {
	return certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)}
}

func TestKeyPairPreflightNeverDials(t *testing.T) {
	_, different := testcert.SelfSigned("router.example.test")
	d, e := New(Config{SSH: sshx.Config{Host: "fixture.example.test", User: "fixture", Password: "fixture"}})
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name      string
		leaf, key []byte
	}{
		{"another certificate's key", fixtureLeaf, different},
		{"truncated key", fixtureLeaf, fixtureKey[:len(fixtureKey)/2]},
		{"trailing distinct key", fixtureLeaf, append(append([]byte{}, fixtureKey...), different...)},
		{"trailing junk", fixtureLeaf, append(append([]byte{}, fixtureKey...), []byte("fixture junk")...)},
		{"leading key junk", fixtureLeaf, append([]byte("fixture junk\n"), fixtureKey...)},
		{"encrypted or unsupported key", fixtureLeaf, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nfixture\n-----END ENCRYPTED PRIVATE KEY-----\n")},
		{"missing key", fixtureLeaf, nil},
		{"missing certificate", nil, fixtureKey},
		{"leading junk", append([]byte("fixture\n"), fixtureLeaf...), fixtureKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialed := false
			e := d.install(t.Context(), certpush.Certificate{CertPEM: tc.leaf, KeyPEM: tc.key}, func(context.Context, sshx.Config) (*ssh.Client, error) {
				dialed = true
				return nil, errors.New("unexpected dial")
			})
			if e == nil || dialed {
				t.Fatal("invalid leaf/key reached SSH")
			}
		})
	}
}

func TestConfirmedLeafCompensationAfterKeyRefusal(t *testing.T) {
	for _, failCleanup := range []bool{false, true} {
		srv := sshxtest.Start(t)
		router(srv, func(cmd string) (string, bool) {
			if strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, ".key ") {
				return "certificates-imported: 0\nprivate-keys-imported: 0\nkeys-with-no-certificate: 1\n", true
			}
			if strings.Contains(cmd, leafClean) && failCleanup {
				return "fixture-private-router-response", true
			}
			return "", false
		})
		d := newDev(t, srv, false)
		e := d.Install(t.Context(), fixturePair())
		if e == nil || strings.Contains(e.Error(), "fixture-private-router-response") || strings.Contains(e.Error(), "compensation not confirmed") != failCleanup {
			t.Fatalf("unexpected compensation outcome: %v", e)
		}
		stage := testStage(t, srv)
		var compensate, stageCleanup int
		for _, exec := range srv.Execs() {
			switch {
			case exec.Cmd == ownedLeafCleanupCmd(stage, fixtureFingerprint()):
				compensate++
			case exec.Cmd == stagingCleanupCmd([]string{stage + ".crt", stage + ".key"}):
				stageCleanup++
			case strings.HasPrefix(exec.Cmd, "/ip service set ") || strings.Contains(exec.Cmd, "/certificate remove"):
				t.Fatal("performed unrelated service change or broad deletion")
			}
		}
		if compensate != 1 || stageCleanup != 1 {
			t.Fatalf("expected exact leaf compensation and staging removal, got %d/%d", compensate, stageCleanup)
		}
	}
}

func TestLostBetweenImportsCompensatesOnlyConfirmedExactLeaf(t *testing.T) {
	srv := sshxtest.Start(t)
	d := newDev(t, srv, false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	router(srv, func(cmd string) (string, bool) {
		if strings.HasPrefix(cmd, ":put [:len [/certificate find where name=") {
			cancel() // certificate import already positively acknowledged
			return "1\n", true
		}
		return "", false
	})
	e := d.Install(ctx, fixturePair())
	if !errors.Is(e, context.Canceled) {
		t.Fatalf("expected cancellation at the boundary: %v", e)
	}
	stage := testStage(t, srv)
	compensated := false
	for _, exec := range srv.Execs() {
		if exec.Cmd == ownedLeafCleanupCmd(stage, fixtureFingerprint()) {
			compensated = true
		}
		if strings.HasPrefix(exec.Cmd, "/certificate import") && strings.Contains(exec.Cmd, ".key ") {
			t.Fatal("key import dispatched after cancel")
		}
	}
	if !compensated {
		t.Fatal("the uniquely named confirmed leaf was not inspected/compensated")
	}
}

func TestUncertainKeyMutationDoesNotDelete(t *testing.T) {
	srv := sshxtest.Start(t)
	d := newDev(t, srv, false)
	var old atomic.Pointer[ssh.Client]
	dials := 0
	open := func(ctx context.Context, cfg sshx.Config) (*ssh.Client, error) {
		dials++
		client, e := sshx.Dial(ctx, cfg)
		if dials == 1 && e == nil {
			old.Store(client)
		}
		return client, e
	}
	router(srv, func(cmd string) (string, bool) {
		if strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, ".key ") {
			_ = old.Load().Close()
			// Even a partial zero-count response cannot prove completion.
			return "private-keys-imported: 0\ncertificates-imported: 0\n", true
		}
		return "", false
	})
	e := d.install(t.Context(), fixturePair(), open)
	if e == nil {
		t.Fatal("lost key reply reported success")
	}
	stage := testStage(t, srv)
	staged := false
	for _, exec := range srv.Execs() {
		if strings.Contains(exec.Cmd, "/certificate remove") {
			t.Fatal("certificate deleted despite unknown key mutation")
		}
		if exec.Cmd == stagingCleanupCmd([]string{stage + ".crt", stage + ".key"}) {
			staged = true
		}
	}
	if !staged {
		t.Fatal("exact temporary staging files not cleaned")
	}
}

func TestAttemptNamesAreUniqueInSameSecond(t *testing.T) {
	srv := sshxtest.Start(t)
	router(srv, nil)
	d := newDev(t, srv, false)
	for i := 0; i < 2; i++ {
		if e := d.Install(t.Context(), fixturePair()); e != nil {
			t.Fatal(e)
		}
	}
	names := map[string]bool{}
	for _, exec := range srv.Execs() {
		if strings.HasPrefix(exec.Cmd, "/certificate import") && strings.Contains(exec.Cmd, " name=") {
			_, name, _ := strings.Cut(exec.Cmd, " name=")
			names[name] = true
		}
	}
	if len(names) != 2 {
		t.Fatal("imported object name reused at the same timestamp")
	}
}

// The fixture models only inventory, command completion, key attachment and
// exact compensation. It intentionally does not invent actual RouterOS TLS
// behavior; the real harder-cases rerun remains testing's responsibility.
func TestStatefulKeylessRecoveryThenNextInstall(t *testing.T) {
	for _, mode := range []string{"refused", "between", "lost-key", "compensation-refused", "wrong-import-name", "wrong-fingerprint", "lost-cert", "key-count-no-attachment"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "key-count-no-attachment" {
				prev := keyWait
				keyWait = 20 * time.Millisecond
				t.Cleanup(func() { keyWait = prev })
			}
			srv := sshxtest.Start(t)
			d := newDev(t, srv, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			type row struct {
				fp  string
				key bool
			}
			state := map[string]row{}
			var mu sync.Mutex
			var active string
			var latest string
			var imports int
			var first atomic.Pointer[ssh.Client]
			dials := 0
			open := func(c context.Context, cfg sshx.Config) (*ssh.Client, error) {
				dials++
				conn, e := sshx.Dial(c, cfg)
				if dials == 1 && e == nil {
					first.Store(conn)
				}
				return conn, e
			}
			srv.OnExec = func(cmd, _ string) (string, uint32) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case cmd == collisionInventoryCmd:
					var rows []string
					for _, c := range state {
						rows = append(rows, c.fp, "router.example.test")
					}
					return fixtureCollisionInventory(rows...), 0
				case strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, " name="):
					_, latest, _ = strings.Cut(cmd, " name=")
					imports++
					if imports == 1 && (mode == "wrong-import-name" || mode == "lost-cert") {
						state["unrelated-auto-name"] = row{fp: fixtureFingerprint()}
					} else if imports == 1 && mode == "wrong-fingerprint" {
						state[latest] = row{fp: "fixture-other-fingerprint"}
					} else {
						state[latest] = row{fp: fixtureFingerprint()}
					}
					if imports == 1 && mode == "lost-cert" {
						_ = first.Load().Close()
						return "", 0
					}
					return "certificates-imported: 1\nprivate-keys-imported: 0\n", 0
				case cmd == ownedLeafLookup(latest, fixtureFingerprint()):
					if mode == "between" && imports == 1 {
						cancel()
					}
					if c, ok := state[latest]; ok && c.fp == fixtureFingerprint() {
						return "1\n", 0
					}
					return "0\n", 0
				case strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, ".key "):
					if imports == 1 {
						if mode == "key-count-no-attachment" {
							return "certificates-imported: 0\nprivate-keys-imported: 1\n", 0
						}
						if mode == "lost-key" {
							_ = first.Load().Close()
							return "", 0
						}
						return "certificates-imported: 0\nprivate-keys-imported: 0\nkeys-with-no-certificate: 1\n", 0
					}
					c := state[latest]
					c.key = true
					state[latest] = c
					return "certificates-imported: 0\nprivate-keys-imported: 1\n", 0
				case cmd == ownedLeafCleanupCmd(latest, fixtureFingerprint()):
					c, ok := state[latest]
					if mode == "compensation-refused" || !ok || c.fp != fixtureFingerprint() || c.key || latest == active {
						return "", 0
					}
					delete(state, latest)
					return leafClean + "\n", 0
				case strings.Contains(cmd, "/file remove $id"):
					return stagingClean + "\n", 0
				case strings.HasPrefix(cmd, ":put [/certificate get") && strings.HasSuffix(cmd, "private-key]"):
					return fmt.Sprint(state[latest].key) + "\n", 0
				case strings.HasPrefix(cmd, "/ip service set www-ssl certificate="):
					_, name, _ := strings.Cut(cmd, "certificate=")
					if c, ok := state[name]; !ok || !c.key {
						t.Error("would bind a missing or keyless certificate")
						return "failure: fixture", 0
					}
					active = name
					return "", 0
				case strings.HasPrefix(cmd, ":put [/ip service get"):
					return active + "\n", 0
				case strings.Contains(cmd, "/certificate remove $c"):
					t.Error("historical certificate removal is not permitted")
					return "failure: fixture", 0
				default:
					t.Error("unexpected synthetic command")
					return "failure: fixture", 0
				}
			}
			firstErr := d.install(ctx, fixturePair(), open)
			if firstErr == nil {
				t.Fatal("first interrupted/refused run unexpectedly succeeded")
			}
			if (mode == "wrong-import-name" || mode == "wrong-fingerprint") && (!errors.Is(firstErr, certpush.ErrOutcomeUnknown) || !strings.Contains(firstErr.Error(), "compensation not confirmed")) {
				t.Fatalf("unconfirmed ownership did not remain unresolved: %v", firstErr)
			}
			shouldRecover := mode == "refused" || mode == "between"
			mu.Lock()
			remaining := len(state)
			mu.Unlock()
			if shouldRecover && remaining != 0 || !shouldRecover && remaining != 1 {
				t.Fatalf("wrong retained inventory: %d", remaining)
			}
			e := d.Install(t.Context(), fixturePair())
			mu.Lock()
			defer mu.Unlock()
			if shouldRecover {
				if e != nil || imports != 2 || !state[active].key {
					t.Fatalf("next valid install did not recover: %v, imports=%d", e, imports)
				}
			} else if e == nil || imports != 1 || !strings.Contains(e.Error(), "inspect ownership and references") {
				t.Fatalf("unresolved prior import was not held: %v, imports=%d", e, imports)
			}
		})
	}
}
