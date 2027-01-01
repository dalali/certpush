//go:build e2e

package legoflow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/dalali/certpush"
)

// ciFailureMarker never renders an error; only our fixed vocabulary is emitted.
func ciFailureMarker(stage, fallback string, err error) string {
	switch stage {
	case "setup", "readiness", "first-install", "recheck", "renewal", "rsa-install", "ecdsa-install", "verification", "restore":
	default:
		stage = "setup"
	}
	switch fallback {
	case "configuration", "authorization", "issuance", "installation", "certificate", "lifecycle", "unexpected":
	default:
		fallback = "unexpected"
	}
	category := fallback
	switch {
	case errors.Is(err, context.Canceled):
		category = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		category = "deadline"
	case errors.Is(err, certpush.ErrOutcomeUnknown):
		category = "outcome-unknown"
	case errors.Is(err, ErrInstallIncomplete):
		category = "incomplete"
	case errors.Is(err, ErrBackoff):
		category = "backoff"
	default:
		var failure stageError
		if errors.As(err, &failure) {
			switch failure.stage {
			case stageOrder:
				category = "issuance"
			case stageDevice:
				category = "installation"
			}
		}
	}
	marker := "CERTPUSH_CI_FAILURE:" + stage + ":" + category
	if reason := ciReason(err); reason != "" {
		marker += ":" + reason
	}
	return marker
}

// ciReasons is the complete list of reasons that may reach a public log.
// A reason is printed only if it is one of these constants; a provider's
// CIReason must return one of them, never text from the device. Keep this
// list and the one in .github/e2e/quiet-test.sh the same
// (TestCIReasonsMatchQuietTest).
var ciReasons = map[string]bool{
	"transport-interrupted": true,
	"action-top-level-info": true,
	"action-code":           true,
	"action-message-id":     true,
	"action-severity":       true,
	"body-read-failed":      true,
	"body-too-large":        true,
	"body-length-mismatch":  true,
	"outer-shape":           true,
	"invalid-json":          true,
	"duplicate-field":       true,
	"data-missing":          true,
	"data-shape":            true,
	"data-count":            true,
	"certificate-shape":     true,
	"fingerprint-missing":   true,
	"fingerprint-invalid":   true,
	"fingerprint-mismatch":  true,
	"fingerprint-repeated":  true,
	"pem-invalid":           true,
	"pem-mismatch":          true,
	"metadata-invalid":      true,
	"error-field":           true,
	"status-field":          true,
	"success-field":         true,
	"nested-field":          true,
	"contradictory-refusal": true,
}

// ciReason returns the fixed reason a provider attaches to an error for CI,
// or "" when there is none or it isn't on the list.
func ciReason(err error) string {
	var r interface{ CIReason() string }
	if err == nil || !errors.As(err, &r) {
		return ""
	}
	if reason := r.CIReason(); ciReasons[reason] {
		return reason
	}
	return ""
}

func ciFail(t *testing.T, stage, category string, err error) {
	t.Helper()
	fmt.Fprintln(os.Stderr, ciFailureMarker(stage, category, err))
	t.FailNow()
}

func TestCIFailureMarkerOmitsUntrustedText(t *testing.T) {
	const sentinel = "fixture-sensitive-sentinel"
	err := fmt.Errorf("%s: %w", sentinel, context.DeadlineExceeded)
	for _, tt := range []struct {
		stage, fallback string
		err             error
		want            string
	}{
		{"verification", "certificate", err, "verification:deadline"},
		{"rsa-install", "installation", errors.New(sentinel), "rsa-install:installation"},
		{sentinel, sentinel, errors.New(sentinel), "setup:unexpected"},
		{"first-install", "installation", fmt.Errorf("x: %w", reasoned{"data-count", certpush.ErrOutcomeUnknown}), "first-install:outcome-unknown:data-count"},
		{"first-install", "installation", fmt.Errorf("x: %w", reasoned{"action-message-id", certpush.ErrOutcomeUnknown}), "first-install:outcome-unknown:action-message-id"},
		{"first-install", "installation", reasoned{"Fixture sensitive sentinel", nil}, "first-install:installation"},
		{"first-install", "installation", reasoned{"reason-2", nil}, "first-install:installation"},
		{"first-install", "installation", reasoned{"item-count:extra", nil}, "first-install:installation"},
		{"first-install", "installation", reasoned{"item-count", nil}, "first-install:installation"},
		{"first-install", "installation", reasoned{"fingerprint-mismatch", nil}, "first-install:installation:fingerprint-mismatch"},
	} {
		if got := ciFailureMarker(tt.stage, tt.fallback, tt.err); got != "CERTPUSH_CI_FAILURE:"+tt.want {
			t.Errorf("expected fixed marker for %s", tt.want)
		}
	}
}

type reasoned struct {
	reason string
	err    error
}

func (r reasoned) Error() string    { return "reasoned" }
func (r reasoned) Unwrap() error    { return r.err }
func (r reasoned) CIReason() string { return r.reason }

// The shell filter must allow exactly the reasons listed here.
func TestCIReasonsMatchQuietTest(t *testing.T) {
	b, err := os.ReadFile("../.github/e2e/quiet-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^reasons='([a-z -]+)'$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("quiet-test.sh has no reasons list")
	}
	shell := map[string]bool{}
	for _, r := range strings.Fields(string(m[1])) {
		shell[r] = true
		if !ciReasons[r] {
			t.Errorf("quiet-test.sh allows %q, which ciReasons doesn't list", r)
		}
	}
	for r := range ciReasons {
		if !shell[r] {
			t.Errorf("ciReasons lists %q, which quiet-test.sh doesn't allow", r)
		}
	}
}
