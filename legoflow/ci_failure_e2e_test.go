//go:build e2e

package legoflow

import (
	"context"
	"errors"
	"fmt"
	"os"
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
	return "CERTPUSH_CI_FAILURE:" + stage + ":" + category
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
	} {
		if got := ciFailureMarker(tt.stage, tt.fallback, tt.err); got != "CERTPUSH_CI_FAILURE:"+tt.want {
			t.Errorf("expected fixed marker for %s", tt.want)
		}
	}
}
