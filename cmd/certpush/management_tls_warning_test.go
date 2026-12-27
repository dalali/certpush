package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

func TestWarnInsecureManagementTLSUsesOnlySelectedProvider(t *testing.T) {
	t.Setenv("CERTPUSH_REDFISH_INSECURE", "1")
	t.Setenv("CERTPUSH_REDFISH_PASSWORD", "fixture-secret")
	t.Setenv("CERTPUSH_OPNSENSE_INSECURE", "false")
	t.Setenv("CERTPUSH_SSH_INSECURE_HOST_KEY", "true")
	var out bytes.Buffer
	for _, name := range []string{"redfish", "idrac", "ilo", "xcc", "supermicro"} {
		out.Reset()
		warnInsecureManagementTLS(&out, name)
		if strings.Count(out.String(), "Warning:") != 1 || !strings.Contains(out.String(), "CERTPUSH_REDFISH_INSECURE") ||
			strings.Contains(out.String(), "fixture-secret") {
			t.Errorf("%s: expected one safe warning naming the Redfish setting", name)
		}
	}
	for _, name := range []string{"ssh", "opnsense", "unknown"} {
		out.Reset()
		warnInsecureManagementTLS(&out, name)
		if out.Len() != 0 {
			t.Errorf("%s: warning from an unrelated setting", name)
		}
	}
}

func TestCLIRunWarnsButInspectionDoesNot(t *testing.T) {
	dir := t.TempDir()
	env := []string{
		"CERTPUSH_REDFISH_URL=https://fixture.example.test",
		"CERTPUSH_REDFISH_USERNAME=fixture",
		"CERTPUSH_REDFISH_PASSWORD=fixture-secret",
		"CERTPUSH_REDFISH_INSECURE=true",
	}
	// No --accept-tos: the run stops locally before making any requests.
	_, output := runCLIChild(t, dir, []string{"run", "--device", "idrac"}, env)
	if strings.Count(output, "Warning:") != 1 || !strings.Contains(output, "CERTPUSH_REDFISH_INSECURE") ||
		strings.Contains(output, "fixture-secret") || strings.Contains(output, "fixture.example.test") {
		t.Fatal("run did not emit one safe warning")
	}
	for _, args := range [][]string{{"devices"}, {"verify", "--addr", "fixture.example.test:443", "--cert", "absent.pem"}} {
		_, output := runCLIChild(t, dir, args, env)
		if strings.Contains(output, "Warning:") {
			t.Fatal("inspection emitted a management transport warning")
		}
	}
}

func TestCLIDeviceCommandsWarnOnce(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	dir := t.TempDir()
	cert, key := testcert.SelfSigned("fixture.example.test")
	certFile, keyFile := filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, cert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, key, 0600); err != nil {
		t.Fatal(err)
	}
	redfish := []string{"CERTPUSH_REDFISH_URL=" + srv.URL, "CERTPUSH_REDFISH_USERNAME=fixture",
		"CERTPUSH_REDFISH_PASSWORD=fixture-secret", "CERTPUSH_REDFISH_INSECURE=true"}
	netscaler := []string{"CERTPUSH_NETSCALER_URL=" + srv.URL, "CERTPUSH_NETSCALER_USERNAME=fixture",
		"CERTPUSH_NETSCALER_PASSWORD=fixture-secret", "CERTPUSH_NETSCALER_INSECURE=true"}
	for _, tc := range []struct {
		args, env []string
		want      string
	}{
		{[]string{"csr", "--device", "idrac", "--cn", "fixture.example.test"}, redfish, "CERTPUSH_REDFISH_INSECURE"},
		{[]string{"import", "--device", "idrac", "--cert", certFile}, redfish, "CERTPUSH_REDFISH_INSECURE"},
		{[]string{"install", "--device", "netscaler", "--cert", certFile, "--key", keyFile}, netscaler, "CERTPUSH_NETSCALER_INSECURE"},
	} {
		t.Run(tc.args[0], func(t *testing.T) {
			stdout, stderr := runWarningChild(t, dir, tc.args, tc.env)
			first, _, _ := strings.Cut(stderr, "\n")
			if strings.Contains(stdout, "Warning:") || strings.Count(stderr, "Warning:") != 1 || !strings.Contains(first, tc.want) ||
				strings.Contains(first, "fixture-secret") || strings.Contains(first, srv.URL) {
				t.Fatal("command did not lead with one safe transport warning")
			}
		})
	}
	env := []string{"CERTPUSH_SHELLY_URL=" + srv.URL, "CERTPUSH_SHELLY_PASSWORD=fixture-secret",
		"CERTPUSH_SHELLY_INSECURE=true", "CERTPUSH_SHELLY_CA_FILE=" + certFile}
	code, output := runCLIChild(t, dir, []string{"install", "--device", "shelly", "--cert", certFile, "--key", keyFile}, env)
	if code == 0 || strings.Contains(output, "Warning:") || !strings.Contains(output, "set either a trusted CA file or INSECURE, not both") || strings.Contains(output, "fixture-secret") {
		t.Fatal("conflicting trust options did not fail preflight safely")
	}
}

func runWarningChild(t *testing.T, dir string, args, env []string) (string, string) {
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
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && (!errors.As(err, &exit) || ctx.Err() != nil) {
		t.Fatal(err)
	}
	return stdout.String(), stderr.String()
}
