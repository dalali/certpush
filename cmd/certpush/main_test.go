package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
	"github.com/dalali/certpush/legoflow"
)

type noteDev struct{}

func (noteDev) Name() string    { return "opnsense" }
func (noteDev) Address() string { return "fw.example.com:443" }
func (noteDev) Note() string {
	return "select the new certificate under System > Settings > Administration"
}

func TestReportRunShowsNoteWhenRenewed(t *testing.T) {
	certPEM, _ := testcert.SelfSigned("fw.example.com")
	var buf bytes.Buffer
	// Renewed with a verification error still prints the note.
	reportRun(&buf, noteDev{}, legoflow.Result{Renewed: true, Reason: "due", Certificate: certCert(certPEM)})
	out := buf.String()
	if !strings.Contains(out, "select the new certificate") || !strings.Contains(out, "fw.example.com") {
		t.Fatalf("output:\n%s", out)
	}
	buf.Reset()
	reportRun(&buf, noteDev{}, legoflow.Result{Reason: "not due until 2027-03-01T00:00:00Z"})
	if !strings.Contains(buf.String(), "no change, not due") || strings.Contains(buf.String(), "select") {
		t.Fatalf("not-due output:\n%s", buf.String())
	}
	buf.Reset()
	reportRun(&buf, noteDev{}, legoflow.Result{})
	if buf.Len() != 0 {
		t.Fatalf("a failed run with nothing to report printed %q", buf.String())
	}
}

func TestHostOf(t *testing.T) {
	for in, want := range map[string]string{
		"bmc.example.com:443": "bmc.example.com",
		"[2001:db8::1]:443":   "2001:db8::1",
		"bmc.example.com":     "bmc.example.com",
		"[2001:db8::1]":       "2001:db8::1",
	} {
		if got := hostOf(in); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSplitList(t *testing.T) {
	got := splitList(" a.example.com, ,b.example.com,")
	if strings.Join(got, "|") != "a.example.com|b.example.com" {
		t.Fatalf("got %q", got)
	}
}

func TestDefaultKeyTypeFlagIsUsable(t *testing.T) {
	// The default --key-type value must map to a key type lego accepts.
	if _, err := legoflow.ParseKeyType("rsa2048"); err != nil {
		t.Fatal(err)
	}
}

func certCert(p []byte) certpush.Certificate { return certpush.Certificate{CertPEM: p} }

func TestCmdVerify(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	served := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	dir := t.TempDir()
	good := filepath.Join(dir, "good.pem")
	other := filepath.Join(dir, "other.pem")
	otherPEM, _ := testcert.SelfSigned("example.com")
	if err := os.WriteFile(good, served, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, otherPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := cmdVerify(ctx, []string{"--addr", addr, "--cert", good, "--timeout", "10s"}); err != nil {
		t.Fatalf("matching certificate: %v", err)
	}
	if err := cmdVerify(ctx, []string{"--addr", addr, "--cert", other, "--timeout", "1s"}); err == nil {
		t.Fatal("other certificate: want an error")
	}
	if err := cmdVerify(ctx, []string{"--addr", addr, "--timeout", "10s"}); err != nil {
		t.Fatalf("print only: %v", err)
	}
	if err := cmdVerify(ctx, nil); err == nil {
		t.Fatal("missing --addr: want an error")
	}
}

func TestCmdErrorsBeforeTouchingDevices(t *testing.T) {
	ctx := context.Background()
	if err := cmdRun(ctx, []string{"--device", "ssh", "--key-type", "rsa1024"}); err == nil || !strings.Contains(err.Error(), "key type") {
		t.Fatalf("bad key type: %v", err)
	}
	if err := cmdInstall(ctx, []string{"--device", "no-such-device"}); err == nil {
		t.Fatal("unknown device: want an error")
	}
	if err := cmdImport(ctx, []string{"--device", "no-such-device"}); err == nil {
		t.Fatal("unknown device: want an error")
	}
	if err := cmdCSR(ctx, []string{"--device", "no-such-device"}); err == nil {
		t.Fatal("unknown device: want an error")
	}
}
