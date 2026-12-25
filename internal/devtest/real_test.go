package devtest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

// What a device might say in an error, and must never reach the output.
const said = "words-of-the-device"

// talker is a device whose every error quotes it.
type talker struct {
	addr string
	err  error
}

func (d talker) Name() string    { return "talker" }
func (d talker) Address() string { return d.addr }
func (d talker) Install(context.Context, certpush.Certificate) error {
	return d.err
}

// TestTalkerRun is the run whose output TestErrorsStayOut reads.
func TestTalkerRun(t *testing.T) {
	kind := os.Getenv("DEVTEST_TALKER")
	if kind == "" {
		t.Skip("only for TestErrorsStayOut")
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	log, err := os.Create(os.Getenv("DEVTEST_ERRORS"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	t.Setenv("CERTPUSH_TALKER_PASSWORD", "right")
	Real{
		Build: func() (certpush.Device, error) {
			d := talker{addr: srv.Listener.Addr().String()}
			switch kind {
			case "status":
				d.err = fmt.Errorf("talker: import: %w", &httpx.StatusError{Code: 400, Body: said})
			case "plain":
				d.err = errors.New("talker: import: " + said)
			case "silent": // takes everything and never serves it
			case "settings":
				if os.Getenv("CERTPUSH_TALKER_PASSWORD") == "wrong" {
					return nil, errors.New("talker: bad setting " + said)
				}
			}
			return d, nil
		},
		BadLogin: "CERTPUSH_TALKER_PASSWORD=wrong",
		// The fixture serves from the start, so a look that succeeds returns
		// once the quiet time is over and the wait is only an upper bound. For
		// "silent" and "settings" the run then waits out the bound several
		// times on purpose, so theirs is kept short; it is still ten times what
		// a TLS handshake here takes under -race. 50 ms was too short for that.
		Errors: log, Wait: wait(kind), Quiet: time.Millisecond,
		CancelAfter: []time.Duration{time.Millisecond},
	}.Run(t)
}

func wait(kind string) time.Duration {
	if kind == "silent" || kind == "settings" {
		return 500 * time.Millisecond
	}
	return 10 * time.Second
}

// The errors of a run can quote the device, so the test's output only says
// what kind they were.
func TestErrorsStayOut(t *testing.T) {
	for kind, want := range map[string][]string{
		"status":   {"installing a certificate: HTTP status 400", "not because the login was refused: HTTP status 400"},
		"plain":    {"installing a certificate: an error (its text is kept out of this output)"},
		"silent":   {"the expected certificate wasn't served within", "a wrong login was taken"},
		"settings": {"certpush refused the setting itself"},
	} {
		t.Run(kind, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "errors")
			cmd := exec.Command(os.Args[0], "-test.run=^TestTalkerRun$", "-test.v")
			cmd.Env = append(os.Environ(), "DEVTEST_TALKER="+kind, "DEVTEST_ERRORS="+log)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatal("the run passed on a device that takes no certificate")
			}
			if strings.Contains(string(out), said) {
				t.Errorf("the output quotes the device:\n%s", out)
			}
			for _, w := range want {
				if !strings.Contains(string(out), w) {
					t.Errorf("the output doesn't say %q:\n%s", w, out)
				}
			}
			full, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if kind != "silent" && !bytes.Contains(full, []byte(said)) {
				t.Error("the full error isn't in the separate file")
			}
		})
	}
}

func TestLoginRefused(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{fmt.Errorf("x: %w", &httpx.StatusError{Code: 401}), true},
		{&httpx.StatusError{Code: 403}, true},
		{&httpx.StatusError{Code: 500, Body: "HTTP 401"}, false},
		{errors.New("oneview: POST request failed (HTTP 401)"), true},
		{errors.New("ssh: handshake failed: ssh: unable to authenticate"), true},
		{errors.New("dial tcp: connection refused"), false},
		{context.DeadlineExceeded, false},
	} {
		if got := loginRefused(c.err); got != c.want {
			t.Errorf("loginRefused(%v) = %t", c.err, got)
		}
	}
}
