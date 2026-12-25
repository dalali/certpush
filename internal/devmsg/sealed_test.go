package devmsg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type statusErr struct {
	code int
	body string
}

func (e *statusErr) Error() string     { return fmt.Sprintf("HTTP %d: %s", e.code, e.body) }
func (e *statusErr) HTTPStatus() int   { return e.code }
func (e *statusErr) SafeError() string { return fmt.Sprintf("HTTP %d", e.code) }

type exitErr struct{ status int }

type runErr struct{ err error }

func (e *runErr) Error() string     { return "\"reload\": " + e.err.Error() + ": MIIEsecret on stderr" }
func (e *runErr) Unwrap() error     { return e.err }
func (e *runErr) SafeError() string { return "\"reload\": " + describe(e.err) }

func (e *exitErr) Error() string   { return "Process exited with status 3" }
func (e *exitErr) ExitStatus() int { return e.status }

type codeErr struct{}

func (codeErr) Error() string      { return "E42: key -----BEGIN PRIVATE KEY----- rejected" }
func (codeErr) VendorCode() string { return "E42" }
func (codeErr) SafeError() string  { return "error code E42" }

func TestUploadKeepsNoDeviceText(t *testing.T) {
	const secret = "MIIEsecret"
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"status":       {fmt.Errorf("put: %w", &statusErr{400, "bad key " + secret}), "import: HTTP 400"},
		"exit":         {fmt.Errorf("run: %w", &runErr{&exitErr{3}}), "import: \"reload\": exit status 3"},
		"code":         {codeErr{}, "import: error code E42"},
		"cancelled":    {fmt.Errorf("x: %w", context.Canceled), "import: cancelled"},
		"own words":    {Own("the device refused the key type; issue an RSA key"), "import: the device refused the key type; issue an RSA key"},
		"untyped leaf": {errors.New("device said " + secret), "import: " + refused},
		"wrapper text": {fmt.Errorf("%s: %w", secret, &statusErr{409, secret}), "import: HTTP 409"},
		"unsplit":      {fmt.Errorf("%w (the device said %s)", &statusErr{409, secret}, secret), "import: HTTP 409"},
		"joined":       {errors.Join(&statusErr{400, secret}, fmt.Errorf("retry: %w", &statusErr{415, secret})), "import: HTTP 400; HTTP 415"},
		"also":         {Also(&statusErr{400, secret}, "other form", errors.New(secret)), "import: HTTP 400 (other form: " + refused + ")"},
		"said nested":  {WithSaid(fmt.Errorf("%s: %w", secret, &statusErr{403, secret}), " (code 7)", secret), "import: HTTP 403 (code 7)"},
	} {
		got := Upload("import", c.err)
		if got.Error() != c.want || strings.Contains(got.Error(), secret) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
		if !errors.Is(got, c.err) {
			t.Errorf("%s: errors.Is lost the original", name)
		}
	}
	var s *statusErr
	if !errors.As(Upload("import", &statusErr{409, "x"}), &s) || s.code != 409 {
		t.Fatal("errors.As lost the status")
	}
	if Upload("import", nil) != nil {
		t.Fatal("nil became an error")
	}
	inner := Upload("inner", errors.New("x"))
	if Upload("outer", inner) != inner {
		t.Fatal("wrapped twice")
	}
}
