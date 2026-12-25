package netapp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// ONTAP took the change, its answer was lost, and the old certificate is
// still in use when the wait ends: the error has to hold why it ended,
// because the change may still be made.
func TestSwitchNotSeenKeepsTheReason(t *testing.T) {
	for name, c := range map[string]struct {
		wait time.Duration
		stop bool
		want error
	}{
		"out of time": {50 * time.Millisecond, false, context.DeadlineExceeded},
		"cancelled":   {time.Minute, true, context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeONTAP{major: 15, inUse: "old-certpush", dropPatch: true, jobFail: true}
			d := newFake(t, f, "")
			d.cfg.JobTimeout = c.wait
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if c.stop {
				time.AfterFunc(200*time.Millisecond, cancel)
			}
			leaf, key := testcert.SelfSigned("cluster1.example.com")
			err := d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, c.want) || !strings.Contains(err.Error(), "to be in use") {
				t.Fatalf("got %v, want %v in it", err, c.want)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.patches) != 1 || len(f.deleted) != 0 {
				t.Fatalf("%d changes sent, deleted %v", len(f.patches), f.deleted)
			}
		})
	}
}
