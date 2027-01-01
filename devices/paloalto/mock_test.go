package paloalto

import (
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// build makes the device from the settings.
func build() (certpush.Device, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	cfg.CommitTimeout = 2 * time.Second
	cfg.pollEvery = 5 * time.Millisecond
	d, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "paloalto", Options: fakedev.Options{JobTime: 20 * time.Millisecond, Unattended: 300 * time.Millisecond}, Build: build, With: []string{"import", "commit"}, Bugs: []devtest.StepBug{
		// The commit has nothing to do then, and that is taken as success.
		{Step: "another run before POST /api/", Wrong: devtest.WrongSuccess, Why: "#836: another run after the import and before the commit"},
	}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "paloalto", Options: fakedev.Options{JobTime: 20 * time.Millisecond, Unattended: 300 * time.Millisecond}, Build: build}.Run(t)
}
