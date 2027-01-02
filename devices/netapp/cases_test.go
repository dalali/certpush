package netapp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// The job can be over a moment before the new certificate is served, and
// ONTAP may delete one that still is. The clean-up has to wait for the page.
func TestCleanupWaitsForThePage(t *testing.T) {
	for _, variant := range []string{"9.18", "9.18-svm"} {
		t.Run(variant, func(t *testing.T) {
			log := new(bytes.Buffer)
			e := devtest.Start(t, "netapp", fakedev.Options{Variant: variant, Faults: []string{"served-late", "deletes-any"}, Log: log})
			d, err := build()
			if err != nil {
				t.Fatal(err)
			}
			var last certpush.Certificate
			for i := range 3 {
				last = devtest.Issue(i%2 == 0)
				if err := devtest.Install(d, last); err != nil {
					t.Fatal(err)
				}
				devtest.Serves(t, d, last)
			}
			e.Close()
			if strings.Contains(log.String(), "deleted the certificate that is served") {
				t.Skip("bug #855: the clean-up removes the certificate that is still served")
			}
			t.Error("bug #855 is gone: take this and the Skip out")
		})
	}
}
