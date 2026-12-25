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

// steady is how long the certificate has to stay once it shows: a web server
// that reloads can answer with the old and the new certificate for some
// seconds. A third of the wait is enough when that is shorter.
const steady = 10 * time.Second

// Within gives the web server at base the time wait to serve the certificate
// in leafPEM, and then checks that it keeps serving it: when another one or
// no answer follows, the count starts over. That check may end after wait,
// so a server that comes back late gets the whole of it.
//
// It's stricter than certpush.Verify, which takes the matches so far when
// the time is up: here the call's own answer is lost, so only a match at the
// end of the whole check confirms the change. Otherwise the error is failed,
// the call's own error, with a note. When ctx ends first, by a cancel or its
// deadline, the error holds ctx's error too.
func Within(ctx context.Context, wait time.Duration, base *url.URL, leafPEM []byte, failed error) error {
	leaf, err := certpush.LeafFromPEM(leafPEM)
	if err != nil {
		return errors.Join(failed, err)
	}
	hold := min(steady, wait/3)
	end := time.Now().Add(wait)
	// The second hold leaves room for the last check itself.
	wctx, cancel := context.WithDeadline(ctx, end.Add(2*hold))
	defer cancel()
	var since time.Time // first match of the current run of matches
	for {
		pause := wait / 60
		c, err := certpush.Served(wctx, httpx.HostPort(base, "443"), base.Hostname())
		if ctx.Err() != nil {
			return fmt.Errorf("%w, and the check of the served certificate was stopped: %w", failed, ctx.Err())
		}
		if err == nil && c.Equal(leaf) {
			if since.IsZero() {
				since = time.Now()
			}
			if time.Since(since) >= hold {
				return nil
			}
			pause = min(pause, time.Second)
		} else {
			since = time.Time{}
			if time.Now().After(end) {
				return fmt.Errorf("%w, and the new certificate isn't served", failed)
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w, and the check of the served certificate was stopped: %w", failed, ctx.Err())
		case <-wctx.Done():
			return fmt.Errorf("%w, and the new certificate wasn't served long enough to be sure", failed)
		case <-time.After(pause):
		}
	}
}
