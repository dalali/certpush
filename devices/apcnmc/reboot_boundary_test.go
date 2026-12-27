package apcnmc

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
)

// Use the existing synthetic NMC3 command exchange from the NMC3 CLI
// Guide (990-91149). This case intentionally omits the confirmation prompt.
func TestLegacyRebootRequiresConfirmation(t *testing.T) {
	oldWait := rebootWait
	rebootWait = 200 * time.Millisecond
	t.Cleanup(func() { rebootWait = oldWait })
	srv := fakeNMC(t, "E000: test import completed")
	next := srv.OnLine
	srv.OnLine = func(line string) string {
		switch line {
		case "reboot -Y":
			return "E102: test option rejected"
		case "reboot":
			return "test confirmation unavailable"
		default:
			return next(line)
		}
	}
	err := dev(t, srv).ImportSigned(t.Context(), certpush.Certificate{CertPEM: []byte("fixture certificate\n")})
	if err == nil || !strings.Contains(err.Error(), "no confirmation prompt") {
		t.Fatalf("expected an unconfirmed reboot error, got %v", err)
	}
	want := []string{"ssl cert -i /ssl/certpush.crt", "reboot -Y", "reboot"}
	if !slices.Equal(srv.Lines(), want) {
		t.Fatal("expected exactly one import and one attempt at each reboot form, without sending confirmation")
	}
}

func TestVerificationAddressDoesNotReuseSSHPort(t *testing.T) {
	d, err := New(Config{SSH: sshx.Config{Host: "[2001:db8::101]:2222", User: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "apc" || d.Address() != "[2001:db8::101]:443" {
		t.Fatal("expected the device name and the default HTTPS port, not the SSH port")
	}
	d.cfg.HTTPSAddr = "verify.example.test:8443"
	if d.Address() != "verify.example.test:8443" {
		t.Fatal("expected the configured HTTPS verification endpoint")
	}
}
