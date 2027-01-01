package sonicwall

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
	cfg.settle = 6 * time.Second
	d, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "sonicwall", Build: build, With: []string{"import", "commit"}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	// The API has one session for each address, and both runs here come from
	// this machine's, so they share their pending changes.
	const shared = "two runs from one address share one API session"
	devtest.Harder{Name: "sonicwall", Build: build, Limits: map[string]string{
		"back to an earlier certificate":            "SonicOS keeps every certificate it has imported and takes none twice; certpush asks to delete it first",
		"two runs at the same moment":               shared,
		"restart after two runs at the same moment": shared,
		"device goes silent":                        "the run goes on for up to 30 seconds to end its session, too long for this",
	}}.Run(t)
}
