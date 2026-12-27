package legoflow

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certificate"
)

type slowFirstOrder struct {
	acmeClient
	beforeFirst func()
}

func (c *slowFirstOrder) Obtain(r certificate.ObtainRequest) (*certificate.Resource, error) {
	if c.beforeFirst != nil {
		c.beforeFirst()
		c.beforeFirst = nil
	}
	return c.acmeClient.Obtain(r)
}

func TestBackoffStartsWhenAttemptFails(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
		err   error
	}{
		{"local backoff", time.Minute, errors.New("fixture order refused")},
		{"relative retry after", time.Hour, &acme.RateLimitedError{
			ProblemDetails: &acme.ProblemDetails{Type: acme.RateLimitedErr, HTTPStatus: http.StatusTooManyRequests},
			RetryAfter:     "3600",
		}},
		{"absolute retry after", 2 * time.Hour, &acme.RateLimitedError{
			ProblemDetails: &acme.ProblemDetails{Type: acme.RateLimitedErr, HTTPStatus: http.StatusTooManyRequests},
			RetryAfter:     t0.Add(2*time.Hour + 16*time.Minute).UTC().Format(http.TimeFormat),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
			h := newHarness(t, func() []byte { return d.served })
			h.acme.errs = []error{tc.err}
			start := h.now
			client := &slowFirstOrder{acmeClient: h.acme, beforeFirst: func() { h.now = h.now.Add(16 * time.Minute) }}
			newClient = func(context.Context, Options, string) (acmeClient, error) { return client, nil }
			opts := h.opts()
			ctx := t.Context()
			if _, err := Run(ctx, d, opts); err == nil {
				t.Fatal("missing fixture order failure")
			}
			f := newState(opts.StateDir, d, opts.Domains, opts.CADirURL).loadFailures()
			failedAt := start.Add(16 * time.Minute)
			if f == nil || !f.Last.Equal(failedAt) || !f.NextTry.Equal(failedAt.Add(tc.delay)) {
				t.Fatalf("backoff was not based on the failure timestamp: %+v", f)
			}
			h.now = failedAt.Add(tc.delay - time.Nanosecond)
			if _, err := Run(ctx, d, opts); !errors.Is(err, ErrBackoff) || len(h.acme.orders) != 1 {
				t.Fatalf("retry happened before the intended boundary: %v", err)
			}
			h.now = failedAt.Add(tc.delay)
			if res, err := Run(ctx, d, opts); err != nil || !res.Renewed || len(h.acme.orders) != 2 {
				t.Fatalf("retry did not happen at the exact boundary: %v", err)
			}
		})
	}
}
