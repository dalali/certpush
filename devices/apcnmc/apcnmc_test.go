package apcnmc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// fakeNMC answers like the NMC3 CLI: "ssl csr" writes a CSR file, "ssl cert -i"
// needs the certificate file to exist, and "reboot" asks for YES.
func fakeNMC(t *testing.T) *sshxtest.Server {
	srv := sshxtest.Start(t)
	srv.Prompt = "apc>"
	srv.OnLine = func(line string) string {
		f := strings.Fields(line)
		switch {
		case len(f) > 2 && f[0] == "ssl" && f[1] == "csr":
			srv.Files[f[len(f)-1]] = []byte("-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n")
			return "E000: Success"
		case len(f) == 4 && f[0] == "ssl" && f[1] == "cert" && f[2] == "-i":
			if _, ok := srv.File(f[3]); !ok {
				return "E102: Parameter Error"
			}
			return "E000: Success"
		case line == "reboot":
			return "Reboot Network Management Card? Enter 'YES' to continue or <ENTER> to cancel : "
		case line == "YES":
			return "\x00close"
		}
		return "E101: Command Not Found"
	}
	return srv
}

func dev(t *testing.T, srv *sshxtest.Server) *Device {
	d, err := New(Config{SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}, Reboot: true, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCSRAndImport(t *testing.T) {
	srv := fakeNMC(t)
	d := dev(t, srv)
	csr, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ups01.example.com", AlternativeNames: []string{"ups01.example.com", "ups01"}, Country: "US"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(csr), "CERTIFICATE REQUEST") {
		t.Fatalf("csr %q", csr)
	}
	if got := srv.Lines()[0]; got != "ssl csr -CN ups01.example.com -C US -san ups01.example.com -san ups01 certpush.csr" {
		t.Fatalf("csr command %q", got)
	}
	if err := d.ImportSigned(context.Background(), certpush.Certificate{CertPEM: []byte("CERT\n"), ChainPEM: []byte("CHAIN\n")}); err != nil {
		t.Fatal(err)
	}
	if b, _ := srv.File("certpush.crt"); string(b) != "CERT\nCHAIN\n" {
		t.Fatalf("uploaded %q", b)
	}
	lines := srv.Lines()
	if strings.Join(lines[1:], "|") != "ssl cert -i certpush.crt|reboot|YES" {
		t.Fatalf("lines %v", lines)
	}
}

func TestOldFirmware(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.Prompt = "apc>"
	srv.OnLine = func(string) string { return "E101: Command Not Found" }
	_, err := dev(t, srv).GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ups01"})
	if err == nil || !strings.Contains(err.Error(), "update the NMC3 firmware") {
		t.Fatalf("got %v", err)
	}
}
