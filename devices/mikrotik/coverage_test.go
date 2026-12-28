package mikrotik

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestRouterOSCredentialAndOptionValidation(t *testing.T) {
	t.Setenv("CERTPUSH_MIKROTIK_HOST", "router.example.test")
	t.Setenv("CERTPUSH_MIKROTIK_USER", "fixture-user")
	t.Setenv("CERTPUSH_MIKROTIK_PASSWORD", "")
	t.Setenv("CERTPUSH_MIKROTIK_KEY_FILE", "")
	t.Setenv("CERTPUSH_MIKROTIK_API_SSL", "false")
	t.Setenv("CERTPUSH_MIKROTIK_INSECURE_HOST_KEY", "false")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "KEY_FILE or CERTPUSH_MIKROTIK_PASSWORD") {
		t.Fatalf("expected missing SSH authentication error, got %v", err)
	}
	t.Setenv("CERTPUSH_MIKROTIK_KEY_FILE", "synthetic-key-file.pem")
	t.Setenv("CERTPUSH_MIKROTIK_API_SSL", "not-a-boolean")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "API_SSL") {
		t.Fatalf("invalid service switch was accepted: %v", err)
	}
	t.Setenv("CERTPUSH_MIKROTIK_API_SSL", "true")
	t.Setenv("CERTPUSH_MIKROTIK_HTTPS_ADDR", "router.example.test:8443")
	c, err := ConfigFromEnv()
	if err != nil || !c.APISSL || c.HTTPSAddr != "router.example.test:8443" ||
		c.SSH.KeyFile != "synthetic-key-file.pem" || c.SSH.InsecureHostKey {
		t.Fatalf("incorrect authorized SSH and service options: %v", err)
	}
}

func TestRouterOSDoesNotChangeServicesAfterIntermediateRefusal(t *testing.T) {
	s := sshxtest.Start(t)
	// RouterOS certificate import reports a CLI result; the fixture's
	// refusal text is synthetic, not captured output.
	// https://help.mikrotik.com/docs/spaces/ROS/pages/2555969/Certificates
	router(s, func(cmd string) (string, bool) {
		return "failure: fixture rejected chain\n", strings.Contains(cmd, "-chain.crt") &&
			strings.HasPrefix(cmd, "/certificate import")
	})
	d := newDev(t, s, true)
	_, intermediate, _ := testcert.Issued(false, "fixture.example.test")
	err := d.Install(context.Background(), certpush.Certificate{
		CertPEM: []byte(leafPEM), ChainPEM: intermediate, KeyPEM: []byte("fixture key\n"),
	})
	if err == nil || !strings.Contains(err.Error(), "import certificate chain") || strings.Contains(err.Error(), "fixture rejected chain") {
		t.Fatalf("expected intermediate refusal, got %v", err)
	}
	stage := testStage(t, s)
	var filesRemoved bool
	for _, e := range s.Execs() {
		if strings.HasPrefix(e.Cmd, "/ip service set") || strings.Contains(e.Cmd, "/certificate remove") {
			t.Fatalf("changed service or removed certificates after a failed import")
		}
		if e.Cmd == stagingCleanupCmd([]string{stage + ".crt", stage + ".key", stage + "-chain.crt"}) {
			filesRemoved = true
		}
	}
	if !filesRemoved {
		t.Fatal("expected cleanup of staged certificate files")
	}
}

func TestRouterOSWaitForPrivateKeyReturnsContextCancellation(t *testing.T) {
	s := sshxtest.Start(t)
	waitCtx, cancelWait := context.WithCancel(context.Background())
	defer cancelWait()
	// The key lookup uses the documented RouterOS certificate property.
	// https://help.mikrotik.com/docs/spaces/ROS/pages/2555969/Certificates
	router(s, func(cmd string) (string, bool) {
		if strings.HasSuffix(cmd, "private-key]") {
			cancelWait()
			return "false\n", true
		}
		return "", false
	})
	d := newDev(t, s, true)
	// Keep SSH on its own context: cancellation must end the polling wait,
	// not tear down SSH before the false reply reaches waitForKey.
	client, err := sshx.Dial(context.Background(), d.cfg.SSH)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	err = d.waitForKey(waitCtx, client, stamp)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected polling cancellation, got %v", err)
	}
}
