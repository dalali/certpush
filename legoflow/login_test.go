package legoflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type loginUploader struct {
	fakeUploader
	loginErr error
	logins   int
}

func (d *loginUploader) CheckLogin(ctx context.Context) error {
	d.logins++
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("no deadline")
	}
	return d.loginErr
}

// A login that fails is noticed before the order: no certificate is used
// up, no wait starts, and the run after the fix goes through without
// --force. Nothing due means no login either.
func TestRunTriesTheLoginBeforeTheOrder(t *testing.T) {
	refused := errors.New("fake: login refused")
	dev := &loginUploader{fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}, loginErr: refused}
	h := newHarness(t, func() []byte { return dev.served })

	for range 2 {
		res, err := Run(context.Background(), dev, h.opts())
		if !errors.Is(err, refused) || !strings.Contains(err.Error(), "no certificate was ordered") || res.Renewed {
			t.Fatalf("got %+v, %v", res, err)
		}
	}
	if len(h.acme.orders) != 0 || dev.installs != 0 || dev.logins != 2 {
		t.Fatalf("%d orders, %d installs, %d logins", len(h.acme.orders), dev.installs, dev.logins)
	}

	dev.loginErr = nil
	if res, err := Run(context.Background(), dev, h.opts()); err != nil || !res.Renewed {
		t.Fatalf("after the fix: %+v, %v", res, err)
	}
	h.now = h.now.Add(24 * time.Hour)
	if res, err := Run(context.Background(), dev, h.opts()); err != nil || res.Renewed || dev.logins != 3 {
		t.Fatalf("nothing due: %+v, %v, %d logins", res, err, dev.logins)
	}
}
