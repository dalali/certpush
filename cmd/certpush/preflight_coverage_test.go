package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCLIPreflightFailuresAreOffline(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "leaf.pem")
	key := filepath.Join(dir, "key.pem")
	for _, path := range []string{cert, key} {
		if err := os.WriteFile(path, []byte("synthetic preflight input"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	missing := filepath.Join(dir, "absent.pem")
	const login = "fixture-login-value"
	ssh := fixtureSSHEnvironment("fixture.example.test", login)
	redfish := []string{
		"CERTPUSH_REDFISH_URL=https://fixture.example.test",
		"CERTPUSH_REDFISH_USERNAME=fixture-user",
		"CERTPUSH_REDFISH_PASSWORD=" + login,
	}
	csrOutput := filepath.Join(dir, "fixture.csr")
	for _, tc := range []struct {
		name      string
		args, env []string
		code      int
		want      string
	}{
		{name: "unreadable separate chain", args: []string{"install", "--device", "ssh", "--cert", cert, "--key", key, "--chain", missing, "--verify=false", "--verify-timeout", "30s"}, env: ssh, code: 1, want: "absent.pem"},
		{name: "CSR options with missing management URL", args: []string{"csr", "--device", "idrac", "--cn", "fixture.example.test", "--san", "a.example.test, b.example.test", "--org", "Example", "--country", "IL", "--out", csrOutput}, env: redfish[1:], code: 1, want: "CERTPUSH_REDFISH_URL"},
		{name: "import without its signed certificate", args: []string{"import", "--device", "idrac", "--verify=false", "--verify-timeout", "30s"}, env: redfish, code: 1, want: "--cert is required"},
		{name: "verify unreadable expected PEM", args: []string{"verify", "--addr", "fixture.example.test:443", "--server-name", "fixture.example.test", "--cert", missing, "--timeout", "30s"}, code: 1, want: "absent.pem"},
		{name: "verify invalid expected PEM", args: []string{"verify", "--addr", "fixture.example.test:443", "--cert", cert, "--timeout", "30s"}, code: 1, want: "no certificate found"},
		{name: "invalid propagation duration", args: []string{"run", "--dns-propagation-wait", "unparseable"}, code: 2, want: "invalid value"},
		{name: "unsupported key type", args: []string{"run", "--device", "ssh", "--domains", "fixture.example.test", "--email", "fixture-account", "--dns", "cloudflare", "--dns-resolvers", "192.0.2.53:53", "--dns-skip-authoritative-check", "--dns-propagation-wait", "30s", "--force", "--key-type", "unrecognized-fixture-type", "--server", "https://ca.example.test/directory", "--state-dir", dir, "--verify-timeout", "1m"}, env: ssh, code: 1, want: "unrecognized-fixture-type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := runCLIChild(t, dir, tc.args, tc.env)
			if code != tc.code || !strings.Contains(out, tc.want) || strings.Contains(out, login) {
				t.Errorf("exit %d; expected status %d and the preflight diagnostic %q with no login data", code, tc.code, tc.want)
			}
		})
	}
	if _, err := os.Stat(csrOutput); !os.IsNotExist(err) {
		t.Error("failed CSR preflight created the output file")
	}
}

// Exercise the same early file failures inside the instrumented test
// process as well as verifying the child process's public exit contract.
func TestCLIRejectsIncompleteInputBeforeCallingDevice(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "fixture.pem")
	if err := os.WriteFile(input, []byte("synthetic input"), 0600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing-chain.pem")
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "CERTPUSH_SSH_") || strings.HasPrefix(name, "CERTPUSH_REDFISH_") {
			t.Setenv(name, "")
		}
	}
	for _, entry := range fixtureSSHEnvironment("fixture.example.test", "fixture-password") {
		k, v, _ := strings.Cut(entry, "=")
		t.Setenv(k, v)
	}
	t.Setenv("CERTPUSH_REDFISH_URL", "https://fixture.example.test")
	t.Setenv("CERTPUSH_REDFISH_USERNAME", "fixture-user")
	t.Setenv("CERTPUSH_REDFISH_PASSWORD", "fixture-password")
	ctx := context.Background()
	if err := cmdInstall(ctx, []string{"--device", "ssh", "--cert", input, "--key", input, "--chain", missing}); !os.IsNotExist(err) {
		t.Error("install did not report the missing chain file")
	}
	if err := cmdImport(ctx, []string{"--device", "idrac"}); err == nil || !strings.Contains(err.Error(), "--cert is required") {
		t.Error("import accepted missing signed certificate")
	}
	if err := cmdVerify(ctx, []string{"--addr", "not-an-address", "--cert", missing, "--server-name", "fixture.example.test"}); !os.IsNotExist(err) {
		t.Error("verify did not report the missing expected certificate file")
	}
	if err := cmdVerify(ctx, []string{"--addr", "not-an-address", "--cert", input}); err == nil || !strings.Contains(err.Error(), "no certificate found") {
		t.Error("verify accepted invalid expected PEM")
	}
}

// The README usage examples exercise run, install, csr, import and verify.
// Assert every declared option's local parser diagnostic, including the
// additional options listed in those commands' built-in help.
func TestCLIOptionErrorsNameTheFlag(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		command                     string
		values, booleans, durations []string
	}{
		{
			command:   "run",
			values:    []string{"device", "domains", "email", "dns", "dns-resolvers", "server", "state-dir", "key-type"},
			booleans:  []string{"dns-skip-authoritative-check", "accept-tos", "staging", "force", "verify"},
			durations: []string{"dns-propagation-wait", "verify-timeout"},
		},
		{command: "install", values: []string{"device", "cert", "key", "chain"}, booleans: []string{"from-lego-env", "verify"}, durations: []string{"verify-timeout"}},
		{command: "csr", values: []string{"device", "cn", "san", "out", "org", "country"}},
		{command: "import", values: []string{"device", "cert"}, booleans: []string{"verify"}, durations: []string{"verify-timeout"}},
		{command: "verify", values: []string{"addr", "cert", "server-name"}, durations: []string{"timeout"}},
	} {
		t.Run(tc.command, func(t *testing.T) {
			check := func(flag, arg, reason string) {
				t.Helper()
				t.Run(flag, func(t *testing.T) {
					code, out := runCLIChild(t, dir, []string{tc.command, arg}, nil)
					if code != 2 || !strings.Contains(out, reason) || !strings.Contains(out, "-"+flag) {
						t.Errorf("exit %d; expected usage error naming the %s option and %q", code, flag, reason)
					}
				})
			}
			for _, name := range tc.values {
				check(name, "--"+name, "flag needs an argument")
			}
			for _, name := range tc.booleans {
				check(name, "--"+name+"=not-a-bool", "invalid boolean value")
			}
			for _, name := range tc.durations {
				check(name, "--"+name+"=not-a-duration", "invalid value")
			}
		})
	}
}

func TestCLICSRRequiresNonBlankCommonNameBeforeDeviceActions(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	env := []string{"CERTPUSH_REDFISH_URL=" + srv.URL, "CERTPUSH_REDFISH_USERNAME=fixture",
		"CERTPUSH_REDFISH_PASSWORD=fixture", "CERTPUSH_REDFISH_INSECURE=true"}
	for _, tc := range []struct {
		name string
		cn   []string
	}{
		{"omitted", nil},
		{"empty", []string{"--cn="}},
		{"whitespace", []string{"--cn", " \t "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "fixture.csr")
			args := []string{"csr", "--device", "idrac", "--san", "fixture.example.test", "--out", path}
			code, out := runCLIChild(t, dir, append(args, tc.cn...), env)
			if code != 2 || strings.TrimSpace(out) != "certpush: csr: --cn requires a non-blank common name" || requests.Load() != 0 {
				t.Fatalf("expected only the usage error and no device request: exit %d, requests %d, output %q", code, requests.Load(), out)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid input created an output or failed to check its absence: %v", err)
			}
		})
	}
}
