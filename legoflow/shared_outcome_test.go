package legoflow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dalali/certpush/internal/devmsg"
	"testing"

	"github.com/dalali/certpush"
)

type fixtureOutcomeStatus int

func (s fixtureOutcomeStatus) Error() string   { return "fixture HTTP error" }
func (s fixtureOutcomeStatus) HTTPStatus() int { return int(s) }

func TestSharedOutcomePrecedence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		failed bool
	}{
		{"plain", errors.New("fixture"), true},
		{"legacy 500", fixtureOutcomeStatus(500), true},
		{"legacy 403 and cancel", errors.Join(fixtureOutcomeStatus(403), context.Canceled), false},
		{"gateway 502", fixtureOutcomeStatus(502), false},
		{"gateway 503", fixtureOutcomeStatus(503), false},
		{"gateway 504", fixtureOutcomeStatus(504), false},
		{"refusal and gateway", errors.Join(fixtureJobRefusal{}, fixtureOutcomeStatus(503)), true},
		{"refusal", fixtureJobRefusal{}, true},
		{"refusal and cancel", errors.Join(fixtureJobRefusal{}, context.Canceled), true},
		{"refusal and deadline", fmt.Errorf("%w: %w", fixtureJobRefusal{}, context.DeadlineExceeded), true},
		{"refusal and drop", errors.Join(fixtureJobRefusal{}, io.EOF), true},
		{"unknown overrides refusal", errors.Join(certpush.ErrOutcomeUnknown, fixtureJobRefusal{}, context.Canceled), false},
		{"cleanup overrides secondary refusal", errors.Join(certpush.ErrInstallCleanupIncomplete, fixtureJobRefusal{}, context.Canceled), false},
		{"unknown overrides cleanup", errors.Join(certpush.ErrOutcomeUnknown, certpush.ErrInstallCleanupIncomplete, fixtureJobRefusal{}), false},
		{"cancel alone", context.Canceled, false},
		{"drop alone", io.EOF, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := installFailed(stageError{stageDevice, tc.err}); got != tc.failed {
				t.Fatalf("installFailed = %t, want %t", got, tc.failed)
			}
			if installFailed(stageError{stageOrder, tc.err}) {
				t.Fatal("order is not install")
			}
		})
	}
}

func TestSharedOutcomeRenewalState(t *testing.T) {
	for _, tc := range []struct {
		name             string
		err              error
		definite, verify bool
	}{
		{"refusal with stop", errors.Join(fixtureJobRefusal{}, context.Canceled), true, true},
		{"unknown with stop", devmsg.OutcomeUnknown("import", context.Canceled), false, true},
		{"cleanup with refusal", devmsg.CleanupIncomplete("cleanup", errors.Join(fixtureJobRefusal{}, context.Canceled)), false, true},
		{"cleanup verification disabled", devmsg.CleanupIncomplete("cleanup", context.Canceled), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}, installErr: tc.err}
			h := newHarness(t, func() []byte { return dev.served })
			o := h.opts()
			st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
			old, data := h.ca.issue(t, h.now.Add(-70*24*time.Hour), 90*24*time.Hour, o.Domains...)
			dev.served = data
			if err := st.saveInstalled(data); err != nil {
				t.Fatal(err)
			}
			if err := st.saveIssued(data); err != nil {
				t.Fatal(err)
			}
			prior, priorData := h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
			if tc.verify {
				if err := st.savePendingVerification(priorData); err != nil {
					t.Fatal(err)
				}
			}
			o.Force, o.Verify = true, tc.verify
			r, err := Run(t.Context(), dev, o)
			if !errors.Is(err, tc.err) || r.Renewed || len(h.acme.orders) != 1 || dev.installs != 1 {
				t.Fatalf("non-success expected: %+v %v; orders %d installs %d", r, err, len(h.acme.orders), dev.installs)
			}
			if errors.Is(tc.err, certpush.ErrInstallCleanupIncomplete) && (!strings.Contains(err.Error(), "cleanup incomplete") || strings.Contains(err.Error(), "installing it failed")) {
				t.Fatalf("cleanup diagnostic: %v", err)
			}
			issued := st.loadIssued()
			if issued == nil || issued.Equal(old) || !st.loadInstalled().Equal(old) {
				t.Fatal("incorrect issued/installed")
			}
			if f := st.loadFailures(); f == nil || f.InstallFailed != tc.definite {
				t.Fatalf("incorrect refusal record: %+v", f)
			}
			pending, err := st.loadPendingVerification()
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case !tc.verify:
				if len(pending.data) != 0 {
					t.Fatal("unexpected intent")
				}
			case tc.definite:
				if pending.leaf == nil || !pending.leaf.Equal(prior) {
					t.Fatal("prior intent lost")
				}
			default:
				if pending.leaf == nil || !pending.leaf.Equal(issued) {
					t.Fatal("new intent lost")
				}
				// A later exact leaf observation can reconcile publication,
				// never repeat it or imply that cleanup has succeeded.
				o.Force = false
				h.now = st.loadFailures().NextTry
				dev.served = pending.data
				r, err := Run(t.Context(), dev, o)
				if err != nil || r.Renewed || len(h.acme.orders) != 1 || dev.installs != 1 || !st.loadInstalled().Equal(issued) {
					t.Fatalf("exact leaf did not reconcile safely: %+v %v", r, err)
				}
			}
		})
	}
}
