package devtest

import (
	"context"
	"slices"
	"time"
)

// WentDown asks a server for signs of life every half second until five
// tries in a row have failed, and says whether they did before ctx ended.
// The tries overlap, each with a time limit of its own: one that hangs is one
// failure and doesn't hold back the next, so a device that is away for only a
// few seconds is seen, and a single lost connection isn't enough.
func WentDown(ctx context.Context, answers func(context.Context) bool) bool {
	const inARow = 5
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		try int
		ok  bool
	}
	results := make(chan result)
	var failed []bool // by try
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		try := len(failed)
		failed = append(failed, false)
		go func() {
			one, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			r := result{try, answers(one)}
			select {
			case results <- r:
			case <-ctx.Done():
			}
		}()
		for wait := true; wait; {
			select {
			case <-ctx.Done():
				return false
			case <-tick.C:
				wait = false
			case r := <-results:
				if ctx.Err() != nil {
					return false // it may have failed for that reason alone
				}
				failed[r.try] = !r.ok
				for from := max(r.try-inARow+1, 0); from <= r.try && from+inARow <= len(failed); from++ {
					if !slices.Contains(failed[from:from+inARow], false) {
						return true
					}
				}
			}
		}
	}
}
