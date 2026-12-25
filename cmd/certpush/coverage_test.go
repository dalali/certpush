package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

// TestCLIChild invokes the real entry point in a child so process exit codes
// are observable without ending the test runner.
func TestCLIChild(t *testing.T) {
	if os.Getenv("CERTPUSH_TEST_CLI_CHILD") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{"certpush"}, os.Args[i+1:]...)
			main()
			os.Exit(0)
		}
	}
	t.Fatal("missing CLI argument separator")
}

func runCLIChild(t *testing.T, dir string, args, env []string) (int, string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, append([]string{"-test.run=^TestCLIChild$", "--"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append([]string{"CERTPUSH_TEST_CLI_CHILD=1", "GORACE=atexit_sleep_ms=0", "HOME=" + dir, "USERPROFILE=" + dir}, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return exit.ExitCode(), string(out)
	}
	return 0, string(out)
}

func fixtureSSHEnvironment(host, password string) []string {
	return []string{"CERTPUSH_SSH_HOST=" + host, "CERTPUSH_SSH_USER=admin", "CERTPUSH_SSH_PASSWORD=" + password,
		"CERTPUSH_SSH_CERT_PATH=/fixture/leaf.pem", "CERTPUSH_SSH_KEY_PATH=/fixture/key.pem"}
}

func TestCLIExitStatusAndEnvironment(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "leaf.pem")
	if err := os.WriteFile(certPath, []byte("synthetic input; never sent"), 0600); err != nil {
		t.Fatal(err)
	}
	sshEnv := fixtureSSHEnvironment("127.0.0.1:1", "fixture-value")
	install := []string{"install", "--device", "ssh"}
	lego := append(append([]string{}, install...), "--from-lego-env", "--verify=false")
	for _, tc := range []struct {
		name      string
		args, env []string
		code      int
		want      string
	}{
		{name: "no command", code: 2, want: "Usage:"},
		{name: "unknown command", args: []string{"fixture-command"}, code: 2, want: "unknown command"},
		{name: "help", args: []string{"--help"}, want: "Usage:"},
		{name: "version", args: []string{"--version"}, want: "certpush"},
		{name: "device list", args: []string{"devices"}, want: "CERTPUSH_SSH_HOST"},
		{name: "flag error", args: []string{"verify", "--not-a-flag"}, code: 2, want: "flag provided but not defined"},
		{name: "bad duration", args: []string{"verify", "--timeout", "not-a-duration"}, code: 2, want: "invalid value"},
		{name: "verify missing address", args: []string{"verify"}, code: 1, want: "--addr is required"},
		{name: "install missing SSH settings", args: install, code: 1, want: "CERTPUSH_SSH_HOST"},
		{name: "install missing cert", args: install, env: sshEnv, code: 1, want: "--cert is required"},
		{name: "lego missing overrides explicit path", args: append(append([]string{}, lego...), "--cert", certPath), env: sshEnv, code: 1, want: "--cert is required"},
		{name: "lego cert without key", args: lego, env: append(append([]string{}, sshEnv...), "LEGO_CERT_PATH="+certPath), code: 1, want: "--key is required"},
		{name: "CSR uploader mismatch", args: []string{"csr", "--device", "ssh", "--cn", "fixture.example.test"}, env: sshEnv, code: 1, want: "takes an uploaded key"},
		{name: "import uploader mismatch", args: []string{"import", "--device", "ssh"}, env: sshEnv, code: 1, want: "takes an uploaded key"},
		{name: "run requires terms decision before provider access", args: []string{"run", "--device", "ssh", "--key-type", "ec256", "--staging", "--verify=false", "--state-dir", dir}, env: sshEnv, code: 1, want: "--accept-tos"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := runCLIChild(t, dir, tc.args, tc.env)
			if code != tc.code || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d, output %q; want exit %d and %q", code, out, tc.code, tc.want)
			}
			if strings.Contains(out, "fixture-value") {
				t.Fatal("CLI exposed fixture login material")
			}
		})
	}
}

func TestCLIInstallFromLegoPassesLeafChainAndKey(t *testing.T) {
	dir := t.TempDir()
	leaf, chain, key := testcert.Issued(false, "fixture.example.test")
	paths := map[string][]byte{"leaf.pem": leaf, "chain.pem": chain, "key.pem": key}
	for name, value := range paths {
		if err := os.WriteFile(filepath.Join(dir, name), value, 0600); err != nil {
			t.Fatal(err)
		}
	}
	srv := sshxtest.Start(t)
	env := append(fixtureSSHEnvironment(srv.Addr, "pw"), "CERTPUSH_SSH_INSECURE_HOST_KEY=true",
		"LEGO_CERT_PATH="+filepath.Join(dir, "leaf.pem"), "LEGO_CERT_KEY_PATH="+filepath.Join(dir, "key.pem"))
	code, out := runCLIChild(t, dir, []string{"install", "--device", "ssh", "--from-lego-env", "--chain", filepath.Join(dir, "chain.pem"), "--verify=false"}, env)
	if code != 0 || !strings.Contains(out, "verification skipped") {
		t.Fatalf("install exit %d, output %q", code, out)
	}
	var sawBundle, sawKey bool
	for _, call := range srv.Execs() {
		if call.Stdin == string(leaf)+string(chain) {
			sawBundle = true
		}
		if call.Stdin == string(key) {
			sawKey = true
		}
	}
	if !sawBundle || !sawKey {
		t.Fatal("SSH fixture did not receive the leaf chain and separate key")
	}
	if strings.Contains(out, string(key)) {
		t.Fatal("CLI output exposed the fixture private key")
	}
}

// Run the command directly as well as checking the process contract above:
// this exercises the flag-to-provider path in the coverage-instrumented
// test process.
func TestCommandInstallExplicitFilesContinuesWithoutVerification(t *testing.T) {
	dir := t.TempDir()
	leaf, key := testcert.SelfSigned("fixture.example.test")
	certPath, keyPath := filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, leaf, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal(err)
	}
	srv := sshxtest.Start(t)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "CERTPUSH_SSH_") {
			t.Setenv(name, "")
		}
	}
	for _, entry := range append(fixtureSSHEnvironment(srv.Addr, "pw"), "CERTPUSH_SSH_INSECURE_HOST_KEY=true") {
		name, value, _ := strings.Cut(entry, "=")
		t.Setenv(name, value)
	}
	// If the LEGO hook paths are used without its opt-in flag, install fails
	// before operating on the fixture.
	t.Setenv("LEGO_CERT_PATH", filepath.Join(dir, "missing.pem"))
	t.Setenv("LEGO_CERT_KEY_PATH", filepath.Join(dir, "missing.key"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cmdInstall(ctx, []string{"--device", "ssh", "--cert", certPath, "--key", keyPath, "--verify=false", "--verify-timeout", "1s"}); err != nil {
		t.Fatalf("explicit-file install failed: %v", err)
	}
	var sawLeaf, sawKey bool
	for _, call := range srv.Execs() {
		sawLeaf = sawLeaf || call.Stdin == string(leaf)
		sawKey = sawKey || call.Stdin == string(key)
	}
	if !sawLeaf || !sawKey {
		t.Fatal("SSH fixture did not receive the explicitly selected certificate and key")
	}
}
