package legoflow

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// cancelOnNewPending makes cancellation visible at the first Err check
// after the pending intent changes, without racing the install call.
type cancelOnNewPending struct {
	context.Context
	cancel context.CancelFunc
	path   string
	prior  []byte
	seen   []byte
}

func (c *cancelOnNewPending) Err() error {
	if c.Context.Err() == nil {
		if data, err := os.ReadFile(c.path); err == nil && !bytes.Equal(data, c.prior) {
			c.seen = data
			c.cancel()
		}
	}
	return c.Context.Err()
}

func TestRunCancelAfterWritingPendingIntent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		prior bool
	}{{"absent marker", false}, {"earlier marker", true}} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
			h := newHarness(t, func() []byte { return dev.served })
			o := h.opts()
			o.Force = true
			st := newState(o.StateDir, dev, o.Domains, o.CADirURL)
			var prior []byte
			if tc.prior {
				_, prior = h.ca.issue(t, h.now.Add(-time.Hour), 90*24*time.Hour, o.Domains...)
				if err := st.savePendingVerification(prior); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			watched := &cancelOnNewPending{Context: ctx, cancel: cancel, prior: prior, path: st.path("pending-verification", ".pem")}
			res, err := Run(watched, dev, o)
			if !errors.Is(err, context.Canceled) || res.Renewed || len(h.acme.orders) != 1 || dev.installs != 0 {
				t.Fatalf("want cancellation after one order and no install: renewed=%v orders=%d installs=%d err=%v", res.Renewed, len(h.acme.orders), dev.installs, err)
			}
			_, issued := st.loadStateLeaf("issued")
			if len(watched.seen) == 0 || !bytes.Equal(watched.seen, issued) {
				t.Fatal("cancellation did not observe the newly issued leaf in the intent")
			}
			marker, err := st.loadPendingVerification()
			if err != nil || !bytes.Equal(marker.data, prior) || (marker.leaf != nil) != tc.prior {
				t.Fatalf("pending state was not restored: marker present=%v err=%v", marker.leaf != nil, err)
			}
		})
	}
}
