package datapower

import (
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
	d, err := New(cfg)
	if err != nil {
		return nil, err
	}
	d.verify = devtest.Verify
	d.verifyTimeout = 3 * time.Second
	return d, nil
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "datapower", Build: build, With: []string{"import", "commit", "not-served"}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "datapower", Build: build, LeafOnly: true}.Run(t)
}
