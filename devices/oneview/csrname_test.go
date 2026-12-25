package oneview

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// The CSR must also hold the name in the URL. When it doesn't, the error
// says which name is missing and where it comes from.
func TestCSRNamesTheMissingName(t *testing.T) {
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
	if err == nil || !strings.Contains(err.Error(), "it lacks localhost, the name in CERTPUSH_ONEVIEW_URL") {
		t.Fatalf("got %v", err)
	}
	if _, err := d.GenerateCSR(context.Background(), certpush.CSRRequest{CommonName: "ov.example.test", AlternativeNames: []string{"ov.example.test", "localhost"}}); err != nil {
		t.Fatalf("with both names: %v", err)
	}
}
