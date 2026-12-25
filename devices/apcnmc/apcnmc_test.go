package apcnmc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

const csrPEM = "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n"

// fakeNMC behaves as the NMC3 CLI Guide (990-91149) describes, in our own
// words: "ssl csr" saves the CSR in the card's ssl folder, "ssl cert -i"
// fails unless the certificate file is there, and "reboot -Y" asks nothing.
// certCode is the answer to a good "ssl cert -i".
func fakeNMC(t *testing.T, certCode string) *sshxtest.Server {
	srv := sshxtest.Start(t)
	srv.Prompt = "apc@apc>"
	srv.OnLine = func(line string) string {
		f := strings.Fields(line)
		switch {
		case len(f) > 2 && f[0] == "ssl" && f[1] == "csr":
			srv.Files["/ssl/"+f[len(f)-1]] = []byte(csrPEM)
			return "E000: fake: done"
		case len(f) == 4 && f[0] == "ssl" && f[1] == "cert" && f[2] == "-i":
			if _, ok := srv.File(f[3]); !ok {
				return "E102: fake: bad parameter"
			}
			return certCode
		case line == "reboot -Y":
			return "\x00close"
		}
		return "E101: fake: no such command"
	}
	return srv
}

func dev(t *testing.T, srv *sshxtest.Server) *Device {
	d, err := New(Config{SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}, Reboot: true, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCSRAndImport(t *testing.T) {
	srv := fakeNMC(t, "E000: fake: done")
	d := dev(t, srv)
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ups01.example.com", AlternativeNames: []string{"ups01.example.com", "ups01"}, Country: "US", Organization: "Example Corp"})
	if err != nil {
		t.Fatal(err)
	}
	if string(csr) != csrPEM {
		t.Fatalf("csr %q", csr)
	}
	if b, ok := srv.File("/ssl/certpush.csr"); !ok || string(b) != csrPEM {
		t.Fatal("NMC3 must have produced the CSR in its /ssl directory")
	}
	if got := srv.Lines()[0]; got != `ssl csr -CN ups01.example.com -O "Example Corp" -C US -san ups01.example.com -san ups01 certpush.csr` {
		t.Fatalf("csr command %q", got)
	}
	if err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n"), ChainPEM: []byte("CHAIN\n")}); err != nil {
		t.Fatal(err)
	}
	if b, _ := srv.File("/ssl/certpush.crt"); string(b) != "CERT\nCHAIN\n" {
		t.Fatalf("uploaded %q", b)
	}
	lines := srv.Lines()
	if strings.Join(lines[1:], "|") != "ssl cert -i /ssl/certpush.crt|reboot -Y" {
		t.Fatalf("lines %v", lines)
	}
}

func TestImportCommandResponseCodes(t *testing.T) {
	// Schneider Electric NMC3 CLI Guide, Command Response Codes: E001
	// and E002 report success; the E1xx responses below are errors.
	for _, tc := range []struct {
		code, response string
		ok             bool
	}{
		{code: "E001", response: "E001: fake: issued", ok: true},
		{code: "E002", response: "E002: fake: takes effect after a restart", ok: true},
		{code: "E100", response: "E100: fake: command failed"},
		{code: "E102", response: "E102: fake: bad parameter"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			srv := fakeNMC(t, tc.response)
			d := dev(t, srv)
			d.cfg.Reboot = tc.ok && tc.code == "E001"
			if !tc.ok {
				// Leave reboot enabled on errors to verify it never runs.
				d.cfg.Reboot = true
			}
			err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n")})
			if tc.ok && err != nil {
				t.Fatalf("%s should be accepted: %v", tc.code, err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), tc.code)) {
				t.Fatalf("want %s, got %v", tc.code, err)
			}
			if b, ok := srv.File("/ssl/certpush.crt"); !ok || string(b) != "CERT\n" {
				t.Fatal("certificate must be transferred to /ssl before import")
			}
			want := "ssl cert -i /ssl/certpush.crt"
			if tc.ok && d.cfg.Reboot {
				want += "|reboot -Y"
			}
			if got := strings.Join(srv.Lines(), "|"); got != want {
				t.Fatalf("NMC3 commands = %q, want %q", got, want)
			}
		})
	}
}

func TestCSROutsideSSLDirectory(t *testing.T) {
	srv := fakeNMC(t, "E000: fake: done")
	srv.OnLine = func(line string) string {
		f := strings.Fields(line)
		srv.Files[f[len(f)-1]] = []byte(csrPEM)
		return "E000: fake: done"
	}
	if _, err := dev(t, srv).GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ups01"}); err != nil {
		t.Fatal(err)
	}
}

func TestRebootWithoutYFlag(t *testing.T) {
	srv := fakeNMC(t, "E000: fake: done")
	next := srv.OnLine
	srv.OnLine = func(line string) string {
		switch line {
		case "reboot -Y":
			return "E102: fake: bad parameter"
		case "reboot":
			return "fake: type YES to restart: "
		case "YES":
			return "\x00close"
		}
		return next(line)
	}
	d := dev(t, srv)
	if err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n")}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(srv.Lines(), "|"); got != "ssl cert -i /ssl/certpush.crt|reboot -Y|reboot|YES" {
		t.Fatalf("lines %v", got)
	}
}

func TestOldFirmware(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.Prompt = "apc>"
	srv.OnLine = func(string) string { return "E101: fake: no such command" }
	_, err := dev(t, srv).GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ups01"})
	if err == nil || !strings.Contains(err.Error(), "update the NMC3 firmware") {
		t.Fatalf("got %v", err)
	}
}

// No answer to "reboot -Y" within the wait is not a restart: it must fail
// instead of reporting success.
func TestRebootTimeoutIsAnError(t *testing.T) {
	old := rebootWait
	rebootWait = 300 * time.Millisecond
	defer func() { rebootWait = old }()
	srv := fakeNMC(t, "E000: fake: done")
	next := srv.OnLine
	srv.OnLine = func(line string) string {
		if line == "reboot -Y" {
			// Hang at a prompt the provider doesn't expect.
			srv.Prompt = "Are you sure? "
			return ""
		}
		return next(line)
	}
	err := dev(t, srv).ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n")})
	if err == nil || !strings.Contains(err.Error(), "no sign that the card restarted") {
		t.Fatalf("got %v", err)
	}
}

func TestSessionDropped(t *testing.T) {
	for _, err := range []error{io.EOF, fmt.Errorf("read: %w", io.EOF), net.ErrClosed, syscall.ECONNRESET} {
		if !sessionDropped(err) {
			t.Errorf("%v not seen as a dropped session", err)
		}
	}
	if sessionDropped(errors.New("timed out after 30s")) {
		t.Error("timeout seen as a dropped session")
	}
}

func TestConfigFromEnvDefaultsReboot(t *testing.T) {
	t.Setenv("CERTPUSH_APC_HOST", "ups01")
	t.Setenv("CERTPUSH_APC_USER", "apc")
	t.Setenv("CERTPUSH_APC_PASSWORD", "pw")
	t.Setenv("CERTPUSH_APC_REBOOT", "")
	c, err := ConfigFromEnv()
	if err != nil || !c.Reboot {
		t.Fatalf("%+v %v", c, err)
	}
	t.Setenv("CERTPUSH_APC_REBOOT", "false")
	if c, _ := ConfigFromEnv(); c.Reboot {
		t.Fatal("CERTPUSH_APC_REBOOT=false ignored")
	}
}

// Errors from both upload steps keep the card's words out.
func TestUploadErrorsKeepCardWordsOut(t *testing.T) {
	srv := fakeNMC(t, "E100: fake: card words 51fe")
	err := dev(t, srv).ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n")})
	if err == nil || !strings.Contains(err.Error(), "apc: import certificate") || !strings.Contains(err.Error(), "E100") || strings.Contains(err.Error(), "51fe") {
		t.Fatalf("import: got %v", err)
	}
	srv = fakeNMC(t, "E000: Success")
	srv.RefuseSCP = "fake: card words 51fe"
	err = dev(t, srv).ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n")})
	if err == nil || !strings.Contains(err.Error(), "apc: copy certificate to the card") || strings.Contains(err.Error(), "51fe") {
		t.Fatalf("copy: got %v", err)
	}
	if len(srv.Lines()) != 0 {
		t.Fatalf("commands ran after a refused copy: %v", srv.Lines())
	}
}

// Every CSR value is quoted when it holds a space, and a value with a line
// break, which would end the command early, is refused.
func TestCSRValuesQuoted(t *testing.T) {
	srv := fakeNMC(t, "E000: Success")
	d := dev(t, srv)
	_, _ = d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ups 01", AlternativeNames: []string{"ups 01", "a b"}, Country: "U S"})
	if got := srv.Lines()[0]; got != `ssl csr -CN "ups 01" -C "U S" -san "ups 01" -san "a b" certpush.csr` {
		t.Fatalf("csr command %q", got)
	}
	n := len(srv.Lines())
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ups01\nreboot -Y"}); err == nil || len(srv.Lines()) != n {
		t.Fatalf("a value with a line break was sent: %v", err)
	}
}
