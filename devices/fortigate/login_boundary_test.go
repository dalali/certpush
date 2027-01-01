package fortigate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// FortiOS supports administrative authentication over SSH:
// https://docs.fortinet.com/document/fortigate/7.2.7/administration-guide/901037/connecting-to-the-cli
// Only the loopback SSH server's generic authentication is used here.
func TestSSHLoginPreflightAuthenticatesWithoutCommands(t *testing.T) {
	srv := sshxtest.Start(t)
	var shells atomic.Int32
	srv.Shell = func(io.ReadWriter) { shells.Add(1) }

	for _, tc := range []struct {
		name, password string
		cancel         bool
		want           string
	}{
		{name: "accepted", password: "pw"},
		{name: "refused", password: "fixture-rejected-password", want: "fortigate:"},
		{name: "canceled", password: "pw", cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(Config{
				BaseURL: "https://forti.example.test",
				SSH: sshx.Config{
					Host: srv.Addr, User: "admin", Password: tc.password, InsecureHostKey: true,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			err = d.CheckLogin(ctx)
			switch {
			case tc.cancel:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("expected a canceled preflight, got %v", err)
				}
			case tc.want != "":
				if err == nil || !strings.HasPrefix(err.Error(), tc.want) ||
					strings.Contains(err.Error(), tc.password) {
					t.Fatal("expected a provider-scoped login error without the fixture credential")
				}
			case err != nil:
				t.Fatalf("fixture authentication failed: %v", err)
			}
		})
	}
	if shells.Load() != 0 || len(srv.Lines()) != 0 {
		t.Fatal("a login preflight must not open a shell or send a command")
	}
}

func TestRESTLoginPreflightDoesNotContactAPI(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("REST-only login preflight must not contact the API")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer s.Close()
	d, err := New(Config{BaseURL: s.URL, Token: "synthetic-rest-token"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CheckLogin(t.Context()); err != nil {
		t.Fatalf("REST-only preflight must be a no-op, got %v", err)
	}
}

type terminalWriteFailure struct{}

func (terminalWriteFailure) Write([]byte) (int, error) {
	return 0, errors.New("private fixture transport detail")
}

func TestCLITransportFailuresKeepDiagnosticsLocal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		w     io.Writer
		want  string
	}{
		{"write fails", "", terminalWriteFailure{}, "SSH write failed"},
		{"connection closes before prompt", "private fixture reply", io.Discard, "no answer from the FortiOS CLI"},
		{"reply exceeds buffer before prompt", strings.Repeat("x", (256<<10)+1), io.Discard, "no answer from the FortiOS CLI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &fortiCLI{r: bufio.NewReader(strings.NewReader(tc.input)), w: tc.w, host: "FGT01"}
			err := c.do(t.Context(), "fixture statement", "fixture step", "local")
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "fixture step: "+tc.want) || strings.Contains(err.Error(), "private fixture") {
				t.Fatal("expected only the safe step diagnostic")
			}
		})
	}
}
