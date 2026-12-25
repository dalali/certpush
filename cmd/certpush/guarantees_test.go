package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/go-acme/lego/v4/lego"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
	"github.com/dalali/certpush/legoflow"
)

// clearEnv empties every variable with one of the prefixes, so settings
// from the environment the tests run in can't leak into a device.
func clearEnv(t *testing.T, prefixes ...string) {
	t.Helper()
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		for _, p := range prefixes {
			if strings.HasPrefix(name, p) {
				t.Setenv(name, "")
			}
		}
	}
}

func setEnv(t *testing.T, entries []string) {
	t.Helper()
	for _, entry := range entries {
		name, value, _ := strings.Cut(entry, "=")
		t.Setenv(name, value)
	}
}

// captureRun replaces legoflow.Run with a fake that records the options
// cmdRun passes, so no CA is contacted.
func captureRun(t *testing.T) *[]legoflow.Options {
	t.Helper()
	var got []legoflow.Options
	old := runFlow
	t.Cleanup(func() { runFlow = old })
	runFlow = func(_ context.Context, _ certpush.Device, o legoflow.Options) (legoflow.Result, error) {
		got = append(got, o)
		return legoflow.Result{Reason: "fake: not due"}, nil
	}
	return &got
}

func TestRunFlagsReachTheRun(t *testing.T) {
	clearEnv(t, "CERTPUSH_SSH_")
	setEnv(t, fixtureSSHEnvironment("fixture.example.test", "fixture-password"))
	got := captureRun(t)
	dir := t.TempDir()
	base := []string{"--device", "ssh", "--domains", "a.example.test,b.example.test", "--email", "fixture-account",
		"--dns", "manual", "--accept-tos", "--state-dir", dir, "--verify=false"}
	const custom = "https://ca.example.test/directory"
	for _, tc := range []struct {
		name  string
		extra []string
		check func(legoflow.Options) string
	}{
		{"staging uses the staging directory", []string{"--staging"}, func(o legoflow.Options) string {
			if o.CADirURL != lego.LEDirectoryStaging {
				return "CADirURL = " + o.CADirURL + ", want Let's Encrypt staging"
			}
			return ""
		}},
		{"staging wins over --server", []string{"--server", custom, "--staging"}, func(o legoflow.Options) string {
			if o.CADirURL != lego.LEDirectoryStaging {
				return "CADirURL = " + o.CADirURL + ", want Let's Encrypt staging"
			}
			return ""
		}},
		{"production by default", nil, func(o legoflow.Options) string {
			if o.CADirURL != lego.LEDirectoryProduction {
				return "CADirURL = " + o.CADirURL + ", want Let's Encrypt production"
			}
			if o.Force || o.DNSSkipAuthoritativeCheck {
				return "force or the authoritative-check skip is on without its flag"
			}
			return ""
		}},
		{"server flag", []string{"--server", custom}, func(o legoflow.Options) string {
			if o.CADirURL != custom {
				return "CADirURL = " + o.CADirURL
			}
			return ""
		}},
		{"force", []string{"--force"}, func(o legoflow.Options) string {
			if !o.Force {
				return "Force is false"
			}
			return ""
		}},
		{"skip authoritative check", []string{"--dns-skip-authoritative-check"}, func(o legoflow.Options) string {
			if !o.DNSSkipAuthoritativeCheck {
				return "DNSSkipAuthoritativeCheck is false"
			}
			return ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*got = nil
			if err := cmdRun(context.Background(), append(append([]string{}, base...), tc.extra...)); err != nil {
				t.Fatal(err)
			}
			if len(*got) != 1 {
				t.Fatalf("legoflow.Run called %d times, want 1", len(*got))
			}
			o := (*got)[0]
			if msg := tc.check(o); msg != "" {
				t.Fatal(msg)
			}
			if !reflect.DeepEqual(o.Domains, []string{"a.example.test", "b.example.test"}) || !o.AcceptTOS || o.Verify || o.StateDir != dir {
				t.Fatalf("other options lost: %+v", o)
			}
		})
	}
}

// fakeRedfishCSR answers a Redfish GenerateCSR and records its body.
type fakeRedfishCSR struct {
	mu     sync.Mutex
	bodies []map[string]any
}

func (f *fakeRedfishCSR) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "fake: bad body", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.bodies = append(f.bodies, body)
	f.mu.Unlock()
	csr := "-----BEGIN CERTIFICATE REQUEST-----\nZmFrZQ==\n-----END CERTIFICATE REQUEST-----\n"
	_ = json.NewEncoder(w).Encode(map[string]string{"CSRString": csr})
}

func TestCSRAddsCommonNameToNames(t *testing.T) {
	fake := &fakeRedfishCSR{}
	srv := httptest.NewTLSServer(fake)
	defer srv.Close()
	clearEnv(t, "CERTPUSH_REDFISH_")
	setEnv(t, []string{"CERTPUSH_REDFISH_URL=" + srv.URL, "CERTPUSH_REDFISH_USERNAME=fixture-user",
		"CERTPUSH_REDFISH_PASSWORD=fixture-password", "CERTPUSH_REDFISH_INSECURE=true",
		"CERTPUSH_REDFISH_CERT_COLLECTION=/fake/certificates"})
	out := filepath.Join(t.TempDir(), "bmc.csr")
	err := cmdCSR(context.Background(), []string{"--device", "redfish", "--cn", "bmc01.example.test",
		"--san", "bmc01-a.example.test,bmc01-b.example.test", "--out", out})
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.bodies) != 1 {
		t.Fatalf("GenerateCSR called %d times, want 1", len(fake.bodies))
	}
	b := fake.bodies[0]
	if b["CommonName"] != "bmc01.example.test" {
		t.Fatalf("CommonName = %v", b["CommonName"])
	}
	want := []any{"bmc01.example.test", "bmc01-a.example.test", "bmc01-b.example.test"}
	if !reflect.DeepEqual(b["AlternativeNames"], want) {
		t.Fatalf("AlternativeNames = %v, want the common name first, then --san: %v", b["AlternativeNames"], want)
	}
	if data, err := os.ReadFile(out); err != nil || !strings.Contains(string(data), "CERTIFICATE REQUEST") {
		t.Fatalf("CSR file: %q, %v", data, err)
	}
}

func writeFiles(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func sshInstallEnv(srv *sshxtest.Server) []string {
	return append(fixtureSSHEnvironment(srv.Addr, "pw"), "CERTPUSH_SSH_INSECURE_HOST_KEY=true")
}

func TestCLIInstallVerificationFailureIsReported(t *testing.T) {
	dir := t.TempDir()
	leaf, chain, key := testcert.Issued(false, "fixture.example.test")
	writeFiles(t, dir, map[string][]byte{"leaf.pem": leaf, "chain.pem": chain, "key.pem": key})
	// The device's HTTPS side keeps serving another certificate.
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer other.Close()
	srv := sshxtest.Start(t)
	env := append(sshInstallEnv(srv), "CERTPUSH_SSH_HTTPS_ADDR="+other.Listener.Addr().String())
	code, out := runCLIChild(t, dir, []string{"install", "--device", "ssh", "--cert", filepath.Join(dir, "leaf.pem"),
		"--chain", filepath.Join(dir, "chain.pem"), "--key", filepath.Join(dir, "key.pem"), "--verify-timeout", "1s"}, env)
	if code != 1 || !strings.Contains(out, "installed, but verification failed") {
		t.Fatalf("exit %d, output %q; want exit 1 and the verification failure", code, out)
	}
	if len(srv.Execs()) == 0 {
		t.Fatal("nothing was installed before the verification")
	}
}

func TestCLIInstallRefusesKeyOfAnotherCertificate(t *testing.T) {
	for _, rsaKey := range []bool{true, false} {
		name := map[bool]string{true: "RSA", false: "EC"}[rsaKey]
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			leaf, chain, _ := testcert.Issued(rsaKey, "fixture.example.test")
			_, _, otherKey := testcert.Issued(rsaKey, "other.example.test")
			writeFiles(t, dir, map[string][]byte{"leaf.pem": leaf, "chain.pem": chain, "key.pem": otherKey})
			srv := sshxtest.Start(t)
			code, out := runCLIChild(t, dir, []string{"install", "--device", "ssh", "--cert", filepath.Join(dir, "leaf.pem"),
				"--chain", filepath.Join(dir, "chain.pem"), "--key", filepath.Join(dir, "key.pem"), "--verify=false"}, sshInstallEnv(srv))
			if code != 1 || !strings.Contains(out, "doesn't belong") {
				t.Fatalf("exit %d, output %q; want exit 1 and the key mismatch", code, out)
			}
			if n := len(srv.Execs()); n != 0 {
				t.Fatalf("%d SSH command(s) ran before the mismatch was caught", n)
			}
			// Execs took the server's lock, so its file map is safe to read.
			if n := len(srv.Files); n != 0 {
				t.Fatalf("%d file(s) written over SSH before the mismatch was caught", n)
			}
		})
	}
}

// pkcs8 rewrites a PEM private key as PKCS #8 ("PRIVATE KEY").
func pkcs8(t *testing.T, keyPEM []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		t.Fatal("fake: key is not PEM")
	}
	if b.Type == "PRIVATE KEY" {
		return keyPEM
	}
	var k any
	var err error
	switch b.Type {
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(b.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	default:
		t.Fatalf("fake: unexpected key type %s", b.Type)
	}
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestCLIInstallSendsPKCS8KeyInTraditionalForm(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rsaKey bool
		want   string
	}{
		{"RSA", true, "RSA PRIVATE KEY"},
		{"EC", false, "EC PRIVATE KEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			leaf, chain, key := testcert.Issued(tc.rsaKey, "fixture.example.test")
			key = pkcs8(t, key)
			writeFiles(t, dir, map[string][]byte{"leaf.pem": leaf, "chain.pem": chain, "key.pem": key})
			srv := sshxtest.Start(t)
			code, out := runCLIChild(t, dir, []string{"install", "--device", "ssh", "--cert", filepath.Join(dir, "leaf.pem"),
				"--chain", filepath.Join(dir, "chain.pem"), "--key", filepath.Join(dir, "key.pem"), "--verify=false"}, sshInstallEnv(srv))
			if code != 0 {
				t.Fatalf("exit %d, output %q", code, out)
			}
			var sent []byte
			for _, call := range srv.Execs() {
				if strings.Contains(call.Stdin, "PRIVATE KEY") {
					sent = []byte(call.Stdin)
				}
			}
			for _, data := range srv.Files {
				if strings.Contains(string(data), "PRIVATE KEY") {
					sent = data
				}
			}
			if sent == nil {
				t.Fatal("no key reached the device")
			}
			b, _ := pem.Decode(sent)
			if b == nil || b.Type != tc.want {
				t.Fatalf("the device got %q, want a %s block", firstLine(sent), tc.want)
			}
			// Still the key of the certificate.
			certLeaf, _ := certpush.SplitLeaf(leaf)
			if _, err := tls.X509KeyPair(certLeaf, sent); err != nil {
				t.Fatalf("the converted key doesn't match the certificate: %v", err)
			}
		})
	}
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(string(b), "\n")
	return s
}
