//go:build e2e

package legoflow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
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

// ciReasonPattern is the only shape of reason that may reach a public log:
// lower-case words joined by hyphens, as a provider's own constants are.
var ciReasonPattern = regexp.MustCompile(`^[a-z]+(-[a-z]+){0,5}$`)

// ciReason returns the fixed reason a provider attaches to an error for CI,
// or "" when there is none or it isn't in the allowed shape. A provider's
// CIReason must return one of its own constants, never device text.
func ciReason(err error) string {
	var r interface{ CIReason() string }
	if err == nil || !errors.As(err, &r) {
		return ""
	}
	reason := r.CIReason()
	if len(reason) > 40 || !ciReasonPattern.MatchString(reason) {
		return ""
	}
	return reason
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
		{"first-install", "installation", fmt.Errorf("x: %w", reasoned{"item-count", certpush.ErrOutcomeUnknown}), "first-install:outcome-unknown:item-count"},
		{"first-install", "installation", reasoned{"Fixture sensitive sentinel", nil}, "first-install:installation"},
		{"first-install", "installation", reasoned{"reason-2", nil}, "first-install:installation"},
		{"first-install", "installation", reasoned{"item-count:extra", nil}, "first-install:installation"},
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
