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

// Within waits until the web server at base serves the certificate in
// leafPEM. When it doesn't in that time, the error is failed, the call's
// own error, with a note.
func Within(ctx context.Context, wait time.Duration, base *url.URL, leafPEM []byte, failed error) error {
	leaf, err := certpush.LeafFromPEM(leafPEM)
	if err != nil {
		return errors.Join(failed, err)
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for {
		c, err := certpush.Served(ctx, httpx.HostPort(base, "443"), base.Hostname())
		if err == nil && c.Equal(leaf) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w, and the new certificate isn't served", failed)
		case <-time.After(wait / 60):
		}
	}
}
