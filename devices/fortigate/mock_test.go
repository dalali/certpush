package fortigate

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
)

// build makes the device from the settings, with a clock that is a second further
// at every run: names on the device have the time in whole seconds.
func build() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	cfg.settle = 6 * time.Second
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
	devtest.Steps{Name: "fortigate", Build: build, With: []string{"import", "intermediate", "commit"}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "fortigate", Build: build}.Run(t)
}
