package apcnmc

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
)

// The fake exercises the NMC3 SSL CSR command and file retrieval workflow.
// https://www.se.com/us/en/download/document/990-91149/
func TestCSRStopsOnInvalidCardResponse(t *testing.T) {
	for _, tc := range []struct {
		name, reply, want string
		file              []byte
	}{
		{name: "command rejected", reply: "E102: test rejection", want: "E102"},
		{name: "unsupported command", reply: "command not found", want: "update the NMC3 firmware"},
		{name: "missing file", reply: "E000", want: "copy CSR"},
		{name: "non-PEM file", reply: "E000", want: "not a PEM CSR", file: []byte("synthetic invalid CSR")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakeNMC(t, "E000")
			if tc.file != nil {
				srv.Files["/ssl/certpush.csr"] = tc.file
			}
			srv.OnLine = func(string) string { return tc.reply }
			got, err := dev(t, srv).GenerateCSR(context.Background(), certpush.CSRRequest{
				CommonName: "appliance.example.test", Organization: "Test Organization", OrgUnit: "Test Unit", Country: "US",
			})
			if len(got) != 0 || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q and no CSR, got %q, %v", tc.want, got, err)
			}
		})
	}
}

func TestMissingCSRCommonNameAndCredentials(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("accepted missing host and user")
	}
	d := &Device{}
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{}); err == nil {
		t.Fatal("accepted missing common name")
	}
	t.Setenv("CERTPUSH_APC_HOST", "appliance.example.test")
	t.Setenv("CERTPUSH_APC_USER", "test")
	t.Setenv("CERTPUSH_APC_PASSWORD", "")
	t.Setenv("CERTPUSH_APC_KEY_FILE", "")
	t.Setenv("CERTPUSH_APC_REBOOT", "true")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "PASSWORD or CERTPUSH_APC_KEY_FILE") {
		t.Fatalf("expected credentials error, got %v", err)
	}
	t.Setenv("CERTPUSH_APC_REBOOT", "not-a-bool")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "CERTPUSH_APC_REBOOT") {
		t.Fatalf("expected invalid reboot configuration, got %v", err)
	}
}

func TestImportStopsAtSSHAuthenticationFailure(t *testing.T) {
	srv := fakeNMC(t, "E000")
	d := dev(t, srv)
	d.cfg.SSH.Password = "incorrect"
	if err := d.ImportSigned(context.Background(), fixtureCert(t)); err == nil {
		t.Fatal("accepted bad SSH credentials")
	}
	if len(srv.Lines()) != 0 {
		t.Fatalf("sent CLI commands after failed authentication")
	}
}

func TestOversizedCSRFile(t *testing.T) {
	srv := fakeNMC(t, "E000")
	srv.OnLine = func(string) string { return "E000" }
	srv.Files["/ssl/certpush.csr"] = make([]byte, (1<<20)+1)
	d := dev(t, srv)
	d.cfg.CSRFile = "/ssl/certpush.csr"
	got, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "appliance.example.test"})
	if len(got) != 0 || err == nil || !strings.Contains(err.Error(), "bad size") {
		t.Fatalf("expected oversized SCP response rejection; bytes=%d error=%v", len(got), err)
	}
}

func TestClosedSSHClientSCP(t *testing.T) {
	srv := fakeNMC(t, "E000")
	d := dev(t, srv)
	c, err := sshx.Dial(context.Background(), d.cfg.SSH)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := scpPutContext(t.Context(), c, "/ssl/certpush.crt", nil, d.cfg.Timeout); err == nil {
		t.Fatal("SCP upload accepted closed client")
	}
	if _, err := scpGetContext(t.Context(), c, "/ssl/certpush.csr", d.cfg.Timeout); err == nil {
		t.Fatal("SCP download accepted closed client")
	}
}

// Exercise failure to obtain a prompt, premature SSH closure, and a rejected
// reboot using the management CLI responses documented in the NMC3 guide.
// https://www.se.com/us/en/download/document/990-91149/
func TestManagementSessionFailures(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		reboot     bool
		line       string
		noPrompt   bool
	}{
		{"CSR shell closed before prompt", "apc:", false, "", true},
		{"CSR shell closed during command", "ssl csr", false, "\x00close", false},
		{"reboot shell closed before prompt", "apc: reboot:", true, "", true},
		{"reboot refused", "E105", true, "E105: test rejection", false},
		{"reboot acknowledged", "", true, "E001", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakeNMC(t, "E000")
			if tc.noPrompt {
				srv.Shell = func(io.ReadWriter) {}
			} else {
				srv.OnLine = func(string) string { return tc.line }
			}
			d := dev(t, srv)
			var err error
			if tc.reboot {
				err = d.reboot(context.Background())
			} else {
				_, err = d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "appliance.example.test"})
			}
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}

func TestSCPAckErrors(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", "EOF"},
		{"\x01test transfer refused\n", "scp: card refused"},
	} {
		err := scpAck(bufio.NewReader(strings.NewReader(tc.input)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected %q, got %v", tc.want, err)
		}
	}
}

func TestSCPTimeoutClosesSession(t *testing.T) {
	srv := fakeNMC(t, "E000")
	arrived := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv.HoldExec = func(cmd string) <-chan struct{} {
		close(arrived)
		return release
	}
	d := dev(t, srv)
	c, err := sshx.Dial(t.Context(), d.cfg.SSH)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	done := make(chan error, 1)
	go func() { _, e := scpGetContext(t.Context(), c, "/ssl/certpush.csr", 2*time.Second); done <- e }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("SCP request did not reach fixture")
	}
	select {
	case err = <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected transfer deadline, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SCP transfer did not stop at its deadline")
	}
	if s, err := c.NewSession(); err == nil {
		_ = s.Close()
		t.Fatal("timed-out connection accepted another session")
	}
}
