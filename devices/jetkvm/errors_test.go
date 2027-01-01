package jetkvm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/devtest"
)

func TestTrustErrorsKeepOnlyTheirKind(t *testing.T) { devtest.TrustErrors(t, safeInstallTrustFailure) }

// slowError is a timeout that isn't the context's own.
type slowError struct{}

func (slowError) Error() string   { return "private fixture" }
func (slowError) Timeout() bool   { return true }
func (slowError) Temporary() bool { return true }

func TestTimeoutOfTheTransport(t *testing.T) {
	d, err := New(Config{BaseURL: "https://127.0.0.1", AdminToken: token})
	if err != nil {
		t.Fatal(err)
	}
	d.client.Transport = installTransport(func(*http.Request) (*http.Response, error) { return nil, slowError{} })
	err = d.Install(t.Context(), bundle(t))
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "private") {
		t.Fatalf("wanted an open end for a timeout, got %v", err)
	}
}

// What a saved renewal record shows of a refusal is certpush's own text with
// the number.
func TestRefusalIsSafeToSave(t *testing.T) {
	err := fmt.Errorf("private fixture: %w", rpcRefusal{code: -32603})
	if got := devmsg.Safe(err); !strings.Contains(got, "-32603") || strings.Contains(got, "private") {
		t.Errorf("saved as %q", got)
	}
}

func TestRPCObject(t *testing.T) {
	for _, tt := range []struct {
		in string
		ok bool
	}{
		{`{"code":1,"message":"x"}`, true},
		{`{}`, true},
		{`[{"code":1}]`, false},
		{`"code"`, false},
		{`null`, false},
		{`{"code":1}{"code":2}`, false},
		{`{"Code":1}`, false},
		{`{"note":1,"note":2}`, false},
	} {
		got, ok := rpcObject([]byte(tt.in), "code")
		if ok != tt.ok {
			t.Errorf("%s: %t", tt.in, ok)
		}
		if ok && !json.Valid([]byte(tt.in)) || !ok && got != nil {
			t.Errorf("%s: fields of an object that isn't one", tt.in)
		}
	}
}
