package netapp

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// build makes the device from the settings, with a clock that is a second further
// at every run: names on the device have the time in whole seconds.
func build() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	cfg.JobTimeout = 6 * time.Second
	cfg.pollEvery = 5 * time.Millisecond
	cfg.now = tick
	d, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return d, nil
}

var seconds atomic.Int64

func tick() time.Time { return time.Unix(1_800_000_000+seconds.Add(1), 0) }

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "netapp", OwnContext: true, Options: fakedev.Options{JobTime: 20 * time.Millisecond}, Build: build, With: []string{"import", "commit", "cleanup"}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "netapp", Options: fakedev.Options{JobTime: 20 * time.Millisecond}, Build: build, RootServed: true, Trust: "CERTPUSH_NETAPP_ROOT_FILE"}.Run(t)
}
