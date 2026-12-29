package legoflow

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
)

// Exercise independent snapshots through Run, with a fresh disk read after
// each invocation. All certificates and device/CA replies are synthetic.
func TestRunRenewalStateMatrix(t *testing.T) {
	type leafID string
	const (
		none leafID = ""
		a    leafID = "A: confirmed"
		b    leafID = "B: pending"
		d    leafID = "D: refused"
		c    leafID = "C: issued after cancellation"
	)
	type transition struct {
		seen      leafID
		wantErr   error
		installed leafID
		pending   leafID
		refused   leafID
	}
	for _, tc := range []struct {
		name    string
		steps   []transition
		stale   bool
		refusal bool
		backoff bool
	}{
		{name: "backoff then exact pending", backoff: true, steps: []transition{
			{b, ErrBackoff, a, b, none},
			{b, nil, b, none, none},
			{none, nil, b, none, none},
		}},
		{name: "offline then exact latest", steps: []transition{
			{none, ErrNotServed, a, b, none},
			{c, nil, c, none, none},
			{none, nil, c, none, none},
		}},
		{name: "older pending confirms without clearing refusal", refusal: true, steps: []transition{
			{d, ErrInstallIncomplete, a, b, d},
			{b, ErrInstallIncomplete, b, none, d},
			{none, ErrInstallIncomplete, b, none, d},
			{c, nil, c, none, none},
		}},
		{name: "stale marker never demotes latest confirmed", stale: true, steps: []transition{
			{none, nil, c, b, none},
			{b, nil, c, b, none},
			{c, nil, c, b, none},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
			h := newHarness(t, func() []byte { return dev.served })
			o := h.opts()
			state := func() *state { return newState(o.StateDir, dev, o.Domains, o.CADirURL) }
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			leaves := make(map[leafID]*x509.Certificate)
			pems := make(map[leafID][]byte)
			rememberIssue := func(id leafID) {
				t.Helper()
				leaf, pem := state().loadStateLeaf("issued")
				if leaf == nil {
					t.Fatalf("missing persisted leaf %s", id)
				}
				for other, prior := range leaves {
					if prior.Equal(leaf) {
						t.Fatalf("%s and %s must be distinct", id, other)
					}
				}
				leaves[id], pems[id] = leaf, pem
			}
			_, err := Run(t.Context(), dev, o)
			must(err)
			rememberIssue(a)

			o.Force, dev.ignore = true, true
			if r, err := Run(t.Context(), dev, o); err == nil || !r.Renewed {
				t.Fatalf("expected accepted but unverified upload: %+v %v", r, err)
			}
			rememberIssue(b)

			if tc.refusal {
				refusal := errors.New("synthetic definite refusal")
				dev.installErr = refusal
				if r, err := Run(t.Context(), dev, o); !errors.Is(err, refusal) || r.Renewed {
					t.Fatalf("expected definite refusal: %+v %v", r, err)
				}
				rememberIssue(d)
			}

			orders, writes := len(h.acme.orders), dev.installs
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h.acme.beforeOrder = cancel
			if r, err := Run(ctx, dev, o); !errors.Is(err, context.Canceled) || r.Renewed {
				t.Fatalf("expected canceled order after issuance: %+v %v", r, err)
			}
			orders++
			if len(h.acme.orders) != orders || dev.installs != writes {
				t.Fatal("canceled issuance must place one order and not touch the device")
			}
			rememberIssue(c)
			h.acme.beforeOrder = nil
			failure := state().loadFailures()
			if failure == nil {
				t.Fatal("canceled issuance lost retry state")
			}
			if tc.stale {
				// State left by a later external confirmation with interrupted marker cleanup.
				must(state().saveInstalled(pems[c]))
				state().clearFailures()
			}
			o.Force = false
			for i, step := range tc.steps {
				dev.served = pems[step.seen]
				if !(tc.backoff && i == 0) {
					h.now = failure.NextTry
				}
				r, err := Run(t.Context(), dev, o)
				if !errors.Is(err, step.wantErr) || r.Renewed || len(h.acme.orders) != orders || dev.installs != writes {
					t.Fatalf("step %d observing %q: result %+v, error %v (want %v), orders %d (want %d), writes %d (want %d)",
						i, step.seen, r, err, step.wantErr, len(h.acme.orders), orders, dev.installs, writes)
				}
				st := state()
				assertLeaf := func(record string, got *x509.Certificate, want leafID) {
					t.Helper()
					if want == none && got != nil || want != none && (got == nil || !got.Equal(leaves[want])) {
						t.Fatalf("step %d observing %q: wrong %s leaf, want %q", i, step.seen, record, want)
					}
				}
				assertLeaf("issued", st.loadIssued(), c)
				assertLeaf("installed", st.loadInstalled(), step.installed)
				assertLeaf("pending", readLeaf(st.path("pending-verification", ".pem")), step.pending)
				f := st.loadFailures()
				if step.refused != none {
					if f == nil || !f.InstallFailed || !f.InstallDeferred || f.InstallLeaf != leafFingerprint(leaves[step.refused]) {
						t.Fatalf("step %d observing %q: missing exact deferred refusal %q", i, step.seen, step.refused)
					}
				} else if f != nil && f.InstallFailed {
					t.Fatalf("step %d observing %q: unexpected definite refusal", i, step.seen)
				}
			}
		})
	}
}
