package legoflow

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

func TestRunGracePreservesDefiniteInstallFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		installErr error
		want       error
	}{
		{"definite refusal", errors.New("synthetic device details"), ErrInstallIncomplete},
		{"uncertain outcome", certpush.ErrOutcomeUnknown, ErrNotServed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"fixture", "fixture.example.test:443"}, installErr: tc.installErr}
			h := newHarness(t, func() []byte { return dev.served })
			o := h.opts()
			old, data := h.ca.issue(t, h.now.Add(-70*24*time.Hour), 90*24*time.Hour, o.Domains...)
			dev.served = data
			st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
			if err := st.saveInstalled(data); err != nil {
				t.Fatal(err)
			}
			o.Force = true
			if _, err := Run(t.Context(), dev, o); !errors.Is(err, tc.installErr) {
				t.Fatalf("expected fixture install failure: %v", err)
			}
			o.Force = false
			f := st.loadFailures()
			h.now = f.NextTry
			issued := st.loadIssued()
			d := decide(h.now, old, o.Domains, noARI, false)
			if issued == nil || !d.Renew || urgent(h.now, old, issued, d) || decide(h.now, issued, o.Domains, noARI, false).Renew {
				t.Fatal("fixture does not enter renewal grace")
			}
			r, err := Run(t.Context(), dev, o)
			if !errors.Is(err, tc.want) || r.Renewed || len(h.acme.orders) != 1 || dev.installs != 1 {
				t.Fatalf("grace outcome = %v, orders %d, installs %d", err, len(h.acme.orders), dev.installs)
			}
			if tc.want == ErrInstallIncomplete && (!strings.Contains(err.Error(), "device serves a different certificate") || !strings.Contains(err.Error(), "the device: refused") || strings.Contains(err.Error(), "synthetic device details")) {
				t.Fatalf("unsafe or incomplete failure summary: %v", err)
			}
			if got := st.loadFailures(); got == nil || *got != *f {
				t.Fatal("grace check changed failure state")
			}
			if !st.loadIssued().Equal(issued) || !st.loadInstalled().Equal(old) {
				t.Fatal("grace check changed certificate state")
			}
		})
	}
}
