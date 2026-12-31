package devtest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// box is a made-up device for the script itself: one HTTP call installs a
// certificate, another listener serves it, and a restart loads it from disk.
// fault is one way of getting it wrong.
type box struct {
	mu           sync.Mutex
	fault        string
	served, disk *tls.Certificate
	factory      *tls.Certificate
	files        int
	list         []string        // every certificate that was imported
	names        map[string]bool // their common names
	listed       int             // how many there were when the script first asked
	api, web     *httptest.Server
}

const boxPassword = "Correct-Horse-7"

func newBox(t *testing.T, fault string) *box {
	t.Helper()
	certPEM, keyPEM := testcert.SelfSigned(Domain)
	first, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	b := &box{fault: fault, served: &first, disk: &first, factory: &first, names: map[string]bool{}, list: []string{"the first one"}}
	b.web = httptest.NewUnstartedServer(http.NotFoundHandler())
	b.web.Config.ErrorLog = nil
	b.web.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.served == nil {
			return nil, errors.New("no certificate")
		}
		return b.served, nil
	}}
	b.web.StartTLS()
	b.api = httptest.NewServer(http.HandlerFunc(b.install))
	t.Cleanup(func() { b.api.Close(); b.web.Close() })
	t.Setenv("CERTPUSH_BOX_URL", b.api.URL)
	t.Setenv("CERTPUSH_BOX_USERNAME", "admin")
	t.Setenv("CERTPUSH_BOX_PASSWORD", boxPassword)
	return b
}

func (b *box) install(w http.ResponseWriter, r *http.Request) {
	user, pass, _ := r.BasicAuth()
	if (user != "admin" || pass != boxPassword) && b.fault != "takes any login" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var in struct{ Cert, Key []byte }
	body, err := io.ReadAll(r.Body)
	if err == nil {
		time.Sleep(20 * time.Millisecond) // so that two runs can overlap
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil || json.Unmarshal(body, &in) != nil {
		if b.fault == "half an upload breaks it" {
			b.served = nil
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pair, err := tls.X509KeyPair(in.Cert, in.Key)
	if err != nil {
		if b.fault == "a refused certificate stays on disk" {
			b.disk = b.factory
		}
		if b.fault == "a refused certificate swaps the chain" && b.served != nil {
			b.served = &tls.Certificate{Certificate: [][]byte{b.served.Certificate[0], b.factory.Certificate[0]}, PrivateKey: b.served.PrivateKey}
		}
		if b.fault == "says it took a bad pair" {
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if b.names[leaf.Subject.CommonName] && len(leaf.SubjectKeyId) == 0 && b.mixesUp() {
		switch b.fault {
		case "stops too late":
			b.list = append(b.list, leaf.SerialNumber.String())
		case "stops and leaves a file":
			b.files++
		case "stops for another reason":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case "stops without an answer":
			panic(http.ErrAbortHandler)
		}
		if b.fault != "doesn't stop" {
			w.WriteHeader(http.StatusConflict)
			return
		}
	}
	switch {
	case b.fault == "removes old ones":
		b.list = nil
	case b.fault == "removes the last one" && b.listed > 0:
		b.list = b.list[:b.listed]
	}
	b.list = append(b.list, leaf.SerialNumber.String())
	b.names[leaf.Subject.CommonName] = true
	switch b.fault {
	case "drops the chain":
		pair.Certificate = pair.Certificate[:1]
	case "keeps two certificates at most":
		pair.Certificate = pair.Certificate[:min(2, len(pair.Certificate))]
	case "drops the chain of some":
		if leaf.PublicKeyAlgorithm == x509.Ed25519 {
			pair.Certificate = pair.Certificate[:1]
		}
	case "says it took a rare key":
		if leaf.PublicKeyAlgorithm == x509.Ed25519 {
			return
		}
	case "says it took a renewal":
		if b.files > 3 {
			return
		}
	}
	b.files++
	b.served = &pair
	if b.fault != "forgets at a restart" {
		b.disk = &pair
	}
}

func (b *box) restart(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.served = b.disk
	return nil
}

func (b *box) count(context.Context) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fault == "piles up" || b.fault == "stops and leaves a file" {
		return b.files, nil
	}
	return 1, nil
}

// mixesUp says whether the box is one that takes no certificate without a key
// identifier while another one has its common name.
func (b *box) mixesUp() bool { return strings.Contains(b.fault, "stop") }

func (b *box) kept(context.Context) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fault == "lists nothing" {
		return nil, nil
	}
	if b.listed == 0 {
		b.listed = len(b.list)
	}
	return slices.Clone(b.list), nil
}

// boxDevice is the provider for a box.
type boxDevice struct{ url, user, pass, addr, fault string }

type refusedByBox struct{ error }

func (refusedByBox) DeviceRefused() {}

func (d boxDevice) Name() string    { return "box" }
func (d boxDevice) Address() string { return d.addr }
func (d boxDevice) Install(ctx context.Context, c certpush.Certificate) error {
	body, err := json.Marshal(map[string][]byte{"Cert": c.FullChain(), "Key": c.KeyPEM})
	if err != nil {
		return err
	}
	if d.fault == "ignores the cancel" {
		ctx = context.WithoutCancel(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.SetBasicAuth(d.user, d.pass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if d.fault == "reports a cancel as a drop" && ctx.Err() != nil {
			return fmt.Errorf("box: install: %w", io.EOF)
		}
		if d.fault == "takes a lost answer for a success" {
			return nil
		}
		if d.fault == "takes a lost answer for a refusal" {
			return refusedByBox{err}
		}
		return fmt.Errorf("box: install: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		return errors.New("box: there is another certificate with this common name")
	}
	if resp.StatusCode != http.StatusOK {
		if d.fault == "tells the password" {
			return fmt.Errorf("box: %s was refused: %w", d.pass, &httpx.StatusError{Code: resp.StatusCode})
		}
		return fmt.Errorf("box: install: %w", &httpx.StatusError{Code: resp.StatusCode})
	}
	return nil
}

func (b *box) hard(t *testing.T) *Hard {
	settings, err := WrongSettings(os.Environ(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var stops []string
	if b.mixesUp() {
		stops = []string{"no key identifier", "another without a key identifier", "empty subject, no key identifier", "another with neither"}
	}
	return &Hard{
		Stops: stops, StopReason: "common name", Kept: b.kept,
		Real: Real{
			Build: func() (certpush.Device, error) {
				url := os.Getenv("CERTPUSH_BOX_URL")
				if b.fault == "goes past the relay" {
					url = b.api.URL
				}
				return boxDevice{url, os.Getenv("CERTPUSH_BOX_USERNAME"), os.Getenv("CERTPUSH_BOX_PASSWORD"),
					b.web.Listener.Addr().String(), b.fault}, nil
			},
			Domain: Domain, Wait: 2 * time.Second, Quiet: 5 * time.Millisecond,
		},
		Restart: b.restart, Count: b.count, Settings: settings, Cuts: 6, Cancels: 2, CutTimeout: 5 * time.Second, Renewals: 4,
	}
}

// TestHardRehearsal is the run whose output TestHardFindsFaults reads.
func TestHardRehearsal(t *testing.T) {
	fault, ok := os.LookupEnv("DEVTEST_HARD")
	if !ok {
		t.Skip("only for TestHardFindsFaults")
	}
	h := newBox(t, fault).hard(t)
	h.Parts = strings.Split(os.Getenv("DEVTEST_PARTS"), ",")
	if fault == "is slow" {
		h.Budget = time.Nanosecond
	}
	for _, r := range h.Run(t) {
		fmt.Printf("RESULT %s = %s: %s\n", r.Case, r.State, r.Outcome)
	}
}

func TestHardFindsFaults(t *testing.T) {
	for _, tc := range []struct {
		fault, parts string
		failed       []string // cases that must fail; none for a good device
	}{
		{"", "certificates,repeat", nil},
		{"", "connection,settings", nil},
		{"drops the chain", "certificates", nil}, // the first install already fails
		{"keeps two certificates at most", "certificates", []string{"two intermediates", "three intermediates"}},
		{"says it took a bad pair", "certificates", []string{"another certificate's key", "half a key", "no certificate"}},
		{"a refused certificate stays on disk", "certificates", []string{"restart after a refused certificate"}},
		{"a refused certificate swaps the chain", "certificates", []string{"another certificate's key", "half a key"}},
		{"says it took a renewal", "repeat", []string{"back to an earlier certificate"}},
		{"stops at a mix-up", "certificates", nil},
		{"stops too late", "certificates", []string{"no key identifier", "another with neither"}},
		{"stops and leaves a file", "certificates", []string{"no key identifier"}},
		{"stops without an answer", "certificates", []string{"no key identifier"}},
		{"stops for another reason", "certificates", []string{"no key identifier"}},
		{"doesn't stop", "certificates", []string{"no key identifier"}},
		{"removes old ones", "repeat", []string{"4 renewals in a row"}},
		{"removes the last one", "repeat", []string{"4 renewals in a row"}},
		{"lists nothing", "repeat", []string{"4 renewals in a row"}},
		{"piles up", "repeat", []string{"4 renewals in a row"}},
		{"forgets at a restart", "repeat", []string{"restart after an install"}},
		{"half an upload breaks it", "connection", []string{"connection lost partway in a turn"}},
		{"takes a lost answer for a success", "connection", []string{"connection lost before the request"}},
		{"tells the password", "certificates", []string{"half a key"}},
		{"drops the chain of some", "certificates", []string{"Ed25519 key"}},
		{"says it took a rare key", "certificates", []string{"Ed25519 key"}},
		{"takes a lost answer for a refusal", "connection", []string{"connection lost before the answer"}},
		{"reports a cancel as a drop", "connection", nil},
		{"ignores the cancel", "connection", []string{"run cancelled at a step"}},
		{"goes past the relay", "connection", []string{"through a relay"}},
		{"is slow", "repeat", nil},
		{"takes any login", "settings", []string{"wrong username", "wrong password"}},
	} {
		t.Run(tc.fault+" "+tc.parts, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command(os.Args[0], "-test.run=^TestHardRehearsal$", "-test.v")
			cmd.Env = append(os.Environ(), "DEVTEST_HARD="+tc.fault, "DEVTEST_PARTS="+tc.parts)
			b, err := cmd.CombinedOutput()
			out := string(b)
			if tc.fault == "" || tc.fault == "stops at a mix-up" {
				if err != nil || strings.Contains(out, " = failed") || strings.Contains(out, " = not run") {
					t.Fatalf("a good device failed: %v\n%s", err, out)
				}
				return
			}
			if tc.fault == "reports a cancel as a drop" {
				if err != nil || !strings.Contains(out, "RESULT run cancelled at a step = not possible: no error named the cancel") {
					t.Fatalf("a drop that nothing ties to the cancel counts, or fails: %v\n%s", err, out)
				}
				return
			}
			if err == nil {
				t.Fatalf("the fault wasn't found:\n%s", out)
			}
			for _, name := range tc.failed {
				if !strings.Contains(out, "RESULT "+name+" = failed") {
					t.Errorf("%q should have failed:\n%s", name, out)
				}
			}
			if tc.fault == "is slow" && (!strings.Contains(out, "incomplete: ") || strings.Contains(out, " = passed")) {
				t.Errorf("cases that weren't run don't show:\n%s", out)
			}
			if tc.fault == "goes past the relay" && !strings.Contains(out, "RESULT device goes silent = not run") {
				t.Errorf("the cases that need the relay are missing:\n%s", out)
			}
			if strings.Contains(out, boxPassword) {
				t.Error("the output has the password")
			}
		})
	}
}

func TestWrongSettings(t *testing.T) {
	dir := t.TempDir()
	got, err := WrongSettings([]string{
		"CERTPUSH_SSH_HOST=127.0.0.1:2222", "CERTPUSH_SSH_USER=root", "CERTPUSH_SSH_KEY_FILE=/x", "CERTPUSH_SSH_KNOWN_HOSTS=/y",
		"CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:443", "CERTPUSH_SSH_INSECURE_HOST_KEY=false", "CERTPUSH_E2E_DOMAIN=a.example",
		"CERTPUSH_PBS_TOKEN_ID=ops@pbs!deploy", "CERTPUSH_PBS_TOKEN_SECRET=12ab-34cd", "CERTPUSH_PBS_URL=https://127.0.0.1:8007/x", "OTHER_PASSWORD=x",
	}, dir)
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]string{}
	for _, s := range got {
		for k, v := range s.Env {
			all[k] = v
		}
	}
	if len(all) != 7 || len(got) != 7 {
		t.Fatalf("got %d settings: %v", len(got), all)
	}
	for k, want := range map[string]string{
		"CERTPUSH_SSH_USER": "certpush-nobody", "CERTPUSH_PBS_TOKEN_ID": "certpush-nobody@pbs!deploy", "CERTPUSH_PBS_TOKEN_SECRET": "12ab-34ca",
		"CERTPUSH_SSH_KEY_FILE": filepath.Join(dir, "other-login-key"),
	} {
		if all[k] != want {
			t.Errorf("%s = %q, want %q", k, all[k], want)
		}
	}
	if u := all["CERTPUSH_PBS_URL"]; !strings.HasPrefix(u, "https://127.0.0.1:") || !strings.HasSuffix(u, "/x") || strings.Contains(u, ":8007") {
		t.Errorf("URL %q", u)
	}
	if h := all["CERTPUSH_SSH_HOST"]; !strings.HasPrefix(h, "127.0.0.1:") || h == "127.0.0.1:2222" {
		t.Errorf("host %q", h)
	}
	for _, v := range []string{"a", "z", "Z", "0", "9", "ab=", "=="} {
		if w := wrong(v); w == v || len(w) > len(v)+1 {
			t.Errorf("wrong(%q) = %q", v, w)
		}
	}
}

func TestRelayedKnownHosts(t *testing.T) {
	f := filepath.Join(t.TempDir(), "known")
	if err := os.WriteFile(f, []byte("# note\n[127.0.0.1]:2222 ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERTPUSH_TRAEFIK_PORT", "2222")
	rs, err := (&Hard{}).relayed([]string{"CERTPUSH_TRAEFIK_HOST=127.0.0.1", "CERTPUSH_TRAEFIK_PORT=2222", "CERTPUSH_TRAEFIK_KNOWN_HOSTS=" + f})
	if err != nil || len(rs.list) != 1 {
		t.Fatal(rs, err)
	}
	copied := rs.env["CERTPUSH_TRAEFIK_KNOWN_HOSTS"]
	if rs.list[0].target != "127.0.0.1:2222" || rs.env["CERTPUSH_TRAEFIK_HOST"] != "" {
		t.Errorf("target %s, settings %v", rs.list[0].target, rs.env)
	}
	b, _ := os.ReadFile(copied)
	if want := "\n[127.0.0.1]:" + rs.env["CERTPUSH_TRAEFIK_PORT"] + " ssh-ed25519 AAAA\n"; !strings.Contains(string(b), want) {
		t.Errorf("known hosts:\n%s", b)
	}
	rs.close()
	if _, err := os.Stat(copied); !errors.Is(err, os.ErrNotExist) {
		t.Error("the copy of known_hosts stays behind")
	}
	if _, err := (&Hard{}).relayed([]string{"CERTPUSH_BOX_URL=https://192.0.2.1"}); err == nil {
		t.Error("a device elsewhere was relayed")
	}
}

// TestCutterPlans checks that a connection of one plan can't count or break
// anything in the next, and what the relay says it saw.
func TestCutterPlans(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(conn, conn) }()
		}
	}()
	c, err := newCutter(ln.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	dial := func() net.Conn {
		conn, err := net.Dial("tcp", c.addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		return conn
	}
	turn := func(conn net.Conn) error {
		if _, err := conn.Write([]byte("ping")); err != nil {
			return err
		}
		_, err := io.ReadFull(conn, make([]byte, 4))
		return err
	}
	c.arm(cut{})
	old := dial()
	if err := turn(old); err != nil {
		t.Fatal(err)
	}
	if saw := c.disarm(); saw != (passed{turns: 1}) {
		t.Errorf("a plan without a break saw %+v", saw)
	}
	for _, how := range []cutKind{cutRequest, cutHalf, cutAnswer} {
		c.arm(cut{turn: 2, how: how})
		if turn(old) == nil {
			t.Error("a connection of an earlier plan still works")
		}
		conn := dial()
		if err := turn(conn); err != nil {
			t.Fatal(how, err)
		}
		if turn(conn) == nil {
			t.Errorf("%s: the turn got through", how)
		}
		if saw := c.disarm(); saw != (passed{2, true, true, false}) {
			t.Errorf("%s: saw %+v", how, saw)
		}
	}
	c.arm(cut{turn: 3, how: cutRequest})
	if err := turn(dial()); err != nil {
		t.Fatal(err)
	}
	if saw := c.disarm(); saw != (passed{turns: 1}) {
		t.Errorf("a break that wasn't reached: %+v", saw)
	}
}

// TestCutterProof holds that a break counts only when the device had the
// turn, or something was really taken away.
func TestCutterProof(t *testing.T) {
	gone := errors.New("write: broken pipe")
	for _, how := range []cutKind{cutHalf, cutAnswer, cutCall} {
		for _, sent := range []error{nil, gone} {
			fired := false
			c := &cutter{conns: map[*relay]bool{}, plan: cut{turn: 1, how: how, fire: func() { fired = true }}}
			r := &relay{}
			_, after := c.fromClient(r, []byte("ping"))
			if how == cutAnswer {
				_, after = c.fromDevice(r, []byte("pong"))
			}
			if c.broke {
				t.Errorf("%s: counted before anything was sent", how)
			}
			after(sent)
			if want := sent == nil; c.broke != want || fired != (want && how == cutCall) {
				t.Errorf("%s, sent %v: broke %v, fired %v", how, sent, c.broke, fired)
			}
		}
	}
	// A plan that is over by the time the turn is sent stops nothing.
	c := &cutter{conns: map[*relay]bool{}, plan: cut{turn: 1, how: cutCall, fire: func() { t.Error("fired after its plan") }}}
	_, after := c.fromClient(&relay{}, []byte("ping"))
	c.gen++
	if after(nil); c.broke {
		t.Error("a break of an earlier plan counted")
	}
}

// shortConn takes only half of what it is given, and says nothing about it.
type shortConn struct{ net.Conn }

func (shortConn) Write(b []byte) (int, error) { return len(b) / 2, nil }

func TestCutterShortWrite(t *testing.T) {
	c := &cutter{conns: map[*relay]bool{}, plan: cut{turn: 1, how: cutCall, fire: func() { t.Error("fired, but the device doesn't have the turn") }}}
	from, client := net.Pipe()
	go func() {
		_, _ = client.Write([]byte("ping"))
		client.Close()
	}()
	if c.pump(&relay{}, from, shortConn{}, c.fromClient); c.broke {
		t.Error("a turn that the device got in part counted")
	}
}

// TestCutterCall holds that the relay sees whether the device closed the
// connection of a cancelled run itself.
func TestCutterCall(t *testing.T) {
	for _, tc := range []struct {
		name   string
		device func(net.Conn)
		gone   bool
	}{
		{"the device waits", func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }, false},
		{"the device closes after the cancel", func(c net.Conn) { _, _ = io.ReadFull(c, make([]byte, 4)) }, true},
		{"the device closes before it", func(net.Conn) {}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				if conn, err := ln.Accept(); err == nil {
					tc.device(conn)
					_ = conn.(*net.TCPConn).CloseWrite()
				}
			}()
			c, err := newCutter(ln.Addr().String(), "")
			if err != nil {
				t.Fatal(err)
			}
			defer c.close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.arm(cut{turn: 1, how: cutCall, fire: cancel})
			conn, err := net.Dial("tcp", c.addr())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			<-ctx.Done()
			if tc.gone { // the run sees the device's end, not its own
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = conn.Read(make([]byte, 1))
			} else {
				conn.Close()
			}
			saw := c.disarm()
			if want := (passed{1, true, true, tc.gone}); saw != want {
				t.Errorf("saw %+v, want %+v", saw, want)
			}
		})
	}
}

func TestLeft(t *testing.T) {
	served := func(c certpush.Certificate) (chain []*x509.Certificate) {
		for rest := c.FullChain(); ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				return chain
			}
			cert, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			chain = append(chain, cert)
		}
	}
	made := func() (c certpush.Certificate) {
		c.CertPEM, c.ChainPEM, c.KeyPEM = testcert.Make(testcert.Shape{Names: []string{Domain}})
		return c
	}
	old, next := made(), made()
	was := served(old)
	mixed := func(a, b certpush.Certificate) []*x509.Certificate { return append(served(a)[:1:1], served(b)[1:]...) }
	s := Script{Chain: 2}
	for _, tc := range []struct {
		name string
		now  []*x509.Certificate
		may  []certpush.Certificate
		ok   bool
	}{
		{"nothing changed", was, nil, true},
		{"nothing changed, though it might have", was, []certpush.Certificate{next}, true},
		{"the new one", served(next), []certpush.Certificate{next}, true},
		{"the new one after a refusal", served(next), nil, false},
		{"the old one with another chain", mixed(old, next), nil, false},
		{"the old one with another chain, a new one was possible", mixed(old, next), []certpush.Certificate{next}, false},
		{"the old one without its chain", was[:1], nil, false},
		{"the new one with the old chain", mixed(next, old), []certpush.Certificate{next}, false},
		{"the new one without its chain", served(next)[:1], []certpush.Certificate{next}, false},
		{"a third one", served(made()), []certpush.Certificate{next}, false},
	} {
		if err := s.left(was, tc.now, tc.may...); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	refused, open := errors.New("box: refused"), fmt.Errorf("box: %w", context.Canceled)
	for _, tc := range []struct {
		name string
		now  []*x509.Certificate
		err  error
		ok   bool
	}{
		{"a success with the new one", served(next), nil, true},
		{"a success with the old one", was, nil, false},
		{"a refusal with the old one", was, refused, true},
		{"a refusal with the new one", served(next), refused, false},
		{"an open end with the old one", was, open, true},
		{"an open end with the new one", served(next), open, true},
		{"an open end with a mix", mixed(next, old), open, false},
		{"an unknown outcome with the new one", served(next), fmt.Errorf("box: %w", certpush.ErrOutcomeUnknown), true},
	} {
		if note, err := s.ended(was, tc.now, next, tc.err); (err == nil) != tc.ok || note != "" {
			t.Errorf("%s: %q, %v", tc.name, note, err)
		}
	}

	// A provider with an open issue: only its known contradiction passes.
	s.OutcomeIssue = 1
	for _, tc := range []struct {
		name     string
		now      []*x509.Certificate
		err      error
		ok, note bool
	}{
		{"the known contradiction", served(next), refused, true, true},
		{"no contradiction", was, refused, true, false},
		{"the device's own refusal with the new one", served(next), refusedByBox{refused}, false, false},
		{"the new one with the old chain", mixed(next, old), refused, false, false},
		{"the old one with another chain", mixed(old, next), refused, false, false},
		{"a third one", served(made()), refused, false, false},
		{"a success with the old one", was, nil, false, false},
	} {
		note, err := s.ended(was, tc.now, next, tc.err)
		if (err == nil) != tc.ok || (note != "") != tc.note || tc.note && !strings.Contains(note, "#1") {
			t.Errorf("with an open issue, %s: %q, %v", tc.name, note, err)
		}
	}
}

func TestMayRefuse(t *testing.T) {
	unknown := fmt.Errorf("box: save: %w", certpush.ErrOutcomeUnknown)
	pending := errors.New("box: a change is waiting to be applied")
	for _, c := range []struct {
		err, next error
		want      bool
	}{
		{unknown, pending, true},
		{unknown, unknown, false},                      // it changed something itself
		{unknown, context.DeadlineExceeded, false},     // no refusal
		{errors.New("box: cancelled"), pending, false}, // nothing was left behind
		{context.Canceled, pending, false},             // the provider must say that it's unknown
		{nil, pending, false},                          // the run before it worked
	} {
		if got := mayRefuse(c.err, c.next); got != c.want {
			t.Errorf("mayRefuse(%v, %v) = %v", c.err, c.next, got)
		}
	}
}

func TestDefinite(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{errors.New("no"), true},
		{&httpx.StatusError{Code: 400}, true},
		{&httpx.StatusError{Code: 503}, false},
		{refusedByBox{&httpx.StatusError{Code: 503}}, true},
		{errors.Join(certpush.ErrOutcomeUnknown, refusedByBox{io.EOF}), false},
		{fmt.Errorf("box: %w", context.Canceled), false},
		{fmt.Errorf("box: %w", io.ErrUnexpectedEOF), false},
	} {
		if definite(c.err) != c.want {
			t.Errorf("definite(%v) = %v", c.err, !c.want)
		}
	}
}

func TestSpread(t *testing.T) {
	for _, c := range []struct {
		turns, n int
		want     []int
	}{{3, 4, []int{1, 2, 3}}, {10, 2, []int{5, 10}}, {9, 4, []int{2, 4, 6, 9}}, {0, 3, nil}} {
		if got := spread(c.turns, c.n); !slices.Equal(got, c.want) {
			t.Errorf("spread(%d, %d) = %v, want %v", c.turns, c.n, got, c.want)
		}
	}
}
