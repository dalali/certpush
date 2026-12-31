package devmsg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dalali/certpush"
)

func TestSafeUnknownOutcome(t *testing.T) {
	for _, err := range []error{certpush.ErrOutcomeUnknown, fmt.Errorf("fixture-private: %w", certpush.ErrOutcomeUnknown), errors.Join(certpush.ErrOutcomeUnknown, &statusErr{503, "fixture-private"}), errors.Join(certpush.ErrOutcomeUnknown, errors.New("fixture-private")), errors.Join(certpush.ErrOutcomeUnknown, Upload("step", errors.New("fixture-private")))} {
		got := Upload("import", err)
		if !strings.Contains(got.Error(), "unknown") || strings.Contains(got.Error(), "refused") || strings.Contains(got.Error(), "fixture-private") || !errors.Is(got, certpush.ErrOutcomeUnknown) {
			t.Fatalf("bad safe outcome: %s", got)
		}
	}
}

func TestOutcomeHelpersPreserveTypedCauses(t *testing.T) {
	const secret = "fixture-private"
	status := &statusErr{503, secret}
	raw := errors.Join(status, context.Canceled, errors.New(secret))
	for _, tc := range []struct {
		name        string
		err, marker error
		want        string
	}{
		{"unknown", OutcomeUnknown("import", raw), certpush.ErrOutcomeUnknown, "publication outcome unknown"},
		{"cleanup", CleanupIncomplete("cleanup", raw), certpush.ErrInstallCleanupIncomplete, "publication acknowledged, cleanup incomplete"},
		{"wrapped cleanup", CleanupIncomplete("installation", errors.Join(certpush.ErrInstallCleanupIncomplete, raw)), certpush.ErrInstallCleanupIncomplete, "publication acknowledged, cleanup incomplete"},
		{"unknown precedence", CleanupIncomplete("import", errors.Join(certpush.ErrOutcomeUnknown, raw)), certpush.ErrOutcomeUnknown, "publication outcome unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var h HTTPStatuser
			if !errors.Is(tc.err, tc.marker) || !errors.Is(tc.err, context.Canceled) || !errors.As(tc.err, &h) || h.HTTPStatus() != 503 {
				t.Fatal("typed cause lost")
			}
			for _, got := range []string{tc.err.Error(), Safe(tc.err)} {
				if !strings.Contains(got, tc.want) || !strings.Contains(got, "HTTP 503") || !strings.Contains(got, "cancelled") || strings.Contains(got, secret) || strings.Contains(got, "refused") {
					t.Fatalf("unsafe or incomplete summary: %s", got)
				}
			}
		})
	}
}

func TestOutcomeSummaryNestedDispositions(t *testing.T) {
	const private = "fixture-private"
	raw := errors.Join(&statusErr{503, private}, context.Canceled, errors.New(private))
	secondary := CleanupIncomplete("cleanup", raw)
	for _, err := range []error{
		errors.Join(certpush.ErrOutcomeUnknown, secondary),
		OutcomeUnknown("import", secondary),
		Upload("import", errors.Join(certpush.ErrOutcomeUnknown, Upload("step", errors.New(private)), secondary)),
		WithSaid(errors.Join(certpush.ErrOutcomeUnknown, secondary), " (secondary failure)", private),
	} {
		for _, got := range []string{Safe(err), Upload("import", err).Error()} {
			if !strings.Contains(got, "publication outcome unknown") || !strings.Contains(got, "HTTP 503") || !strings.Contains(got, "cancelled") || strings.Contains(got, "acknowledged") || strings.Contains(got, "refused") || strings.Contains(got, private) {
				t.Fatalf("bad disposition summary: %s", got)
			}
		}
	}
}

// A provider's own safe outcome is not the generic error composition that
// can introduce a spurious refusal. Keep the exact operator diagnostic.
type providerUnknown struct{ cause error }

func (e providerUnknown) Error() string {
	return "fixture: HTTP 400 (leaf alone: reply not confirmed; HTTP 503)"
}
func (e providerUnknown) SafeError() string { return e.Error() }
func (e providerUnknown) Unwrap() []error   { return []error{certpush.ErrOutcomeUnknown, e.cause} }

type positiveRefusal struct{}

func (positiveRefusal) Error() string  { return "fixture-private" }
func (positiveRefusal) DeviceRefused() {}

func TestSafePreservesProviderOutcomeDiagnostic(t *testing.T) {
	const private = "fixture-private"
	cause := &statusErr{503, private}
	provider := providerUnknown{cause: cause}
	for _, err := range []error{provider, Wrap("import", provider), Rewritten(provider, func(s string) string { return s }), WithSaid(provider, " (inspect device)", private)} {
		got := Safe(err)
		if !strings.Contains(got, provider.Error()) || strings.Contains(got, private) || !errors.Is(err, certpush.ErrOutcomeUnknown) {
			t.Fatalf("provider diagnostic changed: %s", got)
		}
		var h HTTPStatuser
		if !errors.As(err, &h) || h.HTTPStatus() != 503 {
			t.Fatal("typed cause lost")
		}
	}
	for _, err := range []error{Also(provider, "secondary", errors.New(private)), errors.Join(provider, positiveRefusal{}), providerUnknown{cause: CleanupIncomplete("cleanup", cause)}} {
		got := Safe(err)
		if !strings.Contains(got, "publication outcome unknown") || !strings.Contains(got, "HTTP 503") || strings.Contains(got, "acknowledged") || strings.Contains(got, "refused") || strings.Contains(got, private) {
			t.Fatalf("conflicting outcome escaped: %s", got)
		}
	}
}

// A provider can construct its safe text from a separately classified
// lower-level error. Do not inherit that error's generic refusal label.
type delegatedUnknown struct{ cause error }

func (e delegatedUnknown) Error() string     { return e.SafeError() }
func (e delegatedUnknown) SafeError() string { return "fixture outcome unknown: " + Safe(e.cause) }
func (e delegatedUnknown) Unwrap() []error   { return []error{certpush.ErrOutcomeUnknown, e.cause} }

func TestSafeUnknownRejectsDelegatedGenericRefusal(t *testing.T) {
	provider := delegatedUnknown{cause: errors.New("fixture-private")}
	for _, err := range []error{provider, Wrap("import", provider), Upload("import", provider)} {
		got := Safe(err)
		if !strings.Contains(got, "publication outcome unknown") || strings.Contains(got, refused) || strings.Contains(got, "fixture-private") || !errors.Is(err, certpush.ErrOutcomeUnknown) {
			t.Fatalf("generic refusal contradicted publication outcome: %s", got)
		}
	}
}
