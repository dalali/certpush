package oneview

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// Request the management name before generating a CSR on the appliance.
func TestCSRRejectsAMissingManagementName(t *testing.T) {
	devtest.Start(t, "oneview", fakedev.Options{})
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ov.example.test", AlternativeNames: []string{"ov.example.test"}})
	if err == nil || !strings.Contains(err.Error(), "CERTPUSH_ONEVIEW_URL") || strings.Contains(err.Error(), d.hostname) {
		t.Fatalf("got %v", err)
	}
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ov.example.test", AlternativeNames: []string{"ov.example.test", "localhost"}}); err != nil {
		t.Fatalf("with both names: %v", err)
	}
}
