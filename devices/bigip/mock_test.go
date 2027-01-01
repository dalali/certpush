package bigip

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
	cfg.commitWait, cfg.pollEvery = 6*time.Second, 10*time.Millisecond
	d, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "bigip", Build: build, With: []string{"import", "import-later"}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "bigip", Build: build, Grace: 11 * time.Second}.Run(t)
}
