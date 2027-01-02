package ciscoftd

import (
	"context"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
)

// build makes the device from the settings.
func build() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	cfg.DeployTimeout, cfg.readBack, cfg.pollEvery = 6*time.Second, 3*time.Second, 20*time.Millisecond
	d, err := New(cfg)
	if err != nil {
		return nil, err
	}
	d.confirmHTTPS = func(ctx context.Context, leaf []byte) error {
		return devtest.Verify(ctx, d.Address(), devtest.Domain, leaf)
	}
	return d, nil
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "ciscoftd", Build: build, With: []string{"commit", "web-refused"}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "ciscoftd", Build: build, RootServed: true, Trust: "CERTPUSH_CISCOFTD_ROOT_FILE", Limits: map[string]string{
		"device goes silent": "the run goes on for up to 15 seconds to end its session, too long for this",
	}}.Run(t)
}
