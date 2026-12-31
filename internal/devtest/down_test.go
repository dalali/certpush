package devtest

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestWentDown(t *testing.T) {
	// A try fails at once, or hangs until its time is up, when it starts
	// while the server is away. One that hangs works after all when the
	// server is back in time.
	for _, tc := range []struct {
		name     string
		from, to time.Duration // away
		hangs    bool
		only     int32 // when set, only this try fails
		down     bool
	}{
		{name: "never away"},
		{name: "one try hangs", only: 4, hangs: true},
		{name: "one try fails", only: 4},
		{name: "a short interruption", from: 5 * time.Second, to: 6900 * time.Millisecond},
		{name: "a short interruption that hangs", from: 5 * time.Second, to: 7500 * time.Millisecond, hangs: true},
		{name: "away for four seconds", from: 5 * time.Second, to: 9 * time.Second, down: true},
		{name: "away for seven seconds that hang", from: 200 * time.Millisecond, to: 7200 * time.Millisecond, hangs: true, down: true},
		{name: "away for good", from: 5 * time.Second, to: time.Hour, hangs: true, down: true},
		{name: "away only at the end", from: 58500 * time.Millisecond, to: time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var tries atomic.Int32 // they overlap
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				got := WentDown(ctx, func(ctx context.Context) bool {
					try := tries.Add(1)
					at := time.Since(start)
					if tc.only != try && (at < tc.from || at >= tc.to) {
						return true
					}
					if !tc.hangs {
						return false
					}
					back := time.Hour
					if tc.only == 0 {
						back = tc.to - at
					}
					select {
					case <-ctx.Done():
						return false
					case <-time.After(back):
						return true
					}
				})
				if got != tc.down {
					t.Errorf("down: %v after %v and %d tries", got, time.Since(start), tries.Load())
				}
			})
		})
	}
}
