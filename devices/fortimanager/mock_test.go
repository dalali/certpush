package fortimanager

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
	d.settle = 6 * time.Second
	return d, nil
}

func TestEveryStep(t *testing.T) {
	devtest.Steps{Name: "fortimanager", Build: build, With: []string{"import", "commit"}}.Run(t)
}

func TestHarderCases(t *testing.T) {
	devtest.Harder{Name: "fortimanager", Build: build, LeafOnly: true, Trust: "CERTPUSH_FORTIMANAGER_CA_FILE"}.Run(t)
}
