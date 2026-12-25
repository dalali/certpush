// Package served looks at the certificate a device serves, for providers
// whose last call replaces the certificate of the web server that has to
// answer it: that answer can get lost although the change was made.
package served

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

// steady is how long the certificate has to stay once it shows, as in
// certpush.Verify: a web server that reloads can answer with the old and the
// new certificate for some seconds. A third of the wait is enough when that
// is shorter.
const steady = 10 * time.Second

// Within waits until the web server at base serves the certificate in
// leafPEM, and keeps serving it: when another one or no answer follows, the
// count starts over. A match that still holds when the time is up is enough.
// When it doesn't come to that, the error is failed, the call's own error,
// with a note. A cancelled ctx is always an error.
func Within(ctx context.Context, wait time.Duration, base *url.URL, leafPEM []byte, failed error) error {
	leaf, err := certpush.LeafFromPEM(leafPEM)
	if err != nil {
		return errors.Join(failed, err)
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	hold := min(steady, wait/3)
	var since time.Time // first match of the current run of matches
	for {
		pause := wait / 60
		c, err := certpush.Served(wctx, httpx.HostPort(base, "443"), base.Hostname())
		switch {
		case err == nil && c.Equal(leaf):
			if since.IsZero() {
				since = time.Now()
			}
			if time.Since(since) >= hold && ctx.Err() == nil {
				return nil
			}
			pause = min(pause, time.Second)
		case err != nil && wctx.Err() != nil:
			// The end of the wait cut this check short: it says nothing.
		default:
			since = time.Time{}
		}
		select {
		case <-wctx.Done():
			switch {
			case errors.Is(ctx.Err(), context.Canceled):
				return fmt.Errorf("%w, and the check of the served certificate was stopped: %w", failed, ctx.Err())
			case !since.IsZero():
				return nil
			}
			return fmt.Errorf("%w, and the new certificate isn't served", failed)
		case <-time.After(pause):
		}
	}
}
