package devtest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	b := &box{fault: fault, served: &first, disk: &first, factory: &first}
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
		if b.fault == "says it took a bad pair" {
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch b.fault {
	case "drops the chain":
		pair.Certificate = pair.Certificate[:1]
	case "keeps two certificates at most":
		pair.Certificate = pair.Certificate[:min(2, len(pair.Certificate))]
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
	if b.fault == "piles up" {
		return b.files, nil
	}
	return 1, nil
}

// boxDevice is the provider for a box.
type boxDevice struct{ url, user, pass, addr, fault string }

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
		if d.fault == "takes a lost answer for a success" {
			return nil
		}
		return fmt.Errorf("box: install: %w", err)
	}
	defer resp.Body.Close()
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
	return &Hard{
		Real: Real{
			Build: func() (certpush.Device, error) {
				return boxDevice{os.Getenv("CERTPUSH_BOX_URL"), os.Getenv("CERTPUSH_BOX_USERNAME"), os.Getenv("CERTPUSH_BOX_PASSWORD"),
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
	for _, r := range h.Run(t) {
		fmt.Printf("RESULT %s = %s\n", r.Case, r.Outcome)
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
		{"says it took a renewal", "repeat", []string{"back to an earlier certificate"}},
		{"piles up", "repeat", []string{"4 renewals in a row"}},
		{"forgets at a restart", "repeat", []string{"restart after an install"}},
		{"half an upload breaks it", "connection", []string{"connection lost half a request"}},
		{"takes a lost answer for a success", "connection", []string{"connection lost before the request"}},
		{"tells the password", "certificates", []string{"half a key"}},
		{"takes any login", "settings", []string{"wrong username", "wrong password"}},
	} {
		t.Run(tc.fault+" "+tc.parts, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command(os.Args[0], "-test.run=^TestHardRehearsal$", "-test.v")
			cmd.Env = append(os.Environ(), "DEVTEST_HARD="+tc.fault, "DEVTEST_PARTS="+tc.parts)
			b, err := cmd.CombinedOutput()
			out := string(b)
			if tc.fault == "" {
				if err != nil || strings.Contains(out, "FAILED") || strings.Contains(out, "not run") {
					t.Fatalf("a good device failed: %v\n%s", err, out)
				}
				return
			}
			if err == nil {
				t.Fatalf("the fault wasn't found:\n%s", out)
			}
			for _, name := range tc.failed {
				if !strings.Contains(out, "RESULT "+name+" = FAILED") {
					t.Errorf("%q should have failed:\n%s", name, out)
				}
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
	env, relays, err := (&Hard{}).relayed([]string{"CERTPUSH_TRAEFIK_HOST=127.0.0.1", "CERTPUSH_TRAEFIK_PORT=2222", "CERTPUSH_TRAEFIK_KNOWN_HOSTS=" + f})
	if err != nil || len(relays) != 1 {
		t.Fatal(len(relays), err)
	}
	defer relays[0].close()
	defer os.Remove(env["CERTPUSH_TRAEFIK_KNOWN_HOSTS"])
	if relays[0].target != "127.0.0.1:2222" || env["CERTPUSH_TRAEFIK_HOST"] != "" {
		t.Errorf("target %s, settings %v", relays[0].target, env)
	}
	b, _ := os.ReadFile(env["CERTPUSH_TRAEFIK_KNOWN_HOSTS"])
	if want := "\n[127.0.0.1]:" + env["CERTPUSH_TRAEFIK_PORT"] + " ssh-ed25519 AAAA\n"; !strings.Contains(string(b), want) {
		t.Errorf("known hosts:\n%s", b)
	}
	if _, _, err := (&Hard{}).relayed([]string{"CERTPUSH_BOX_URL=https://192.0.2.1"}); err == nil {
		t.Error("a device elsewhere was relayed")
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
