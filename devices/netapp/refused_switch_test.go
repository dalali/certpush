package netapp

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// A user who may install certificates but not switch the web services must
// not leave one more certificate on ONTAP with every try. What isn't surely
// unused stays.
func TestRefusedSwitch(t *testing.T) {
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	for _, tc := range []struct {
		name    string
		fake    *fakeONTAP
		keepOld bool // Cleanup off
		there   bool // the certificate was installed before
		removed bool
	}{
		{name: "refused", fake: &fakeONTAP{patchCode: http.StatusForbidden}, removed: true},
		{name: "refused, cleanup off", fake: &fakeONTAP{patchCode: http.StatusForbidden}, keepOld: true},
		{name: "refused, installed before", fake: &fakeONTAP{patchCode: http.StatusForbidden}, there: true},
		{name: "refused, and the one in use isn't shown", fake: &fakeONTAP{patchCode: http.StatusForbidden, hideWeb: true}},
		{name: "server error", fake: &fakeONTAP{patchCode: http.StatusServiceUnavailable}},
		{name: "timed out at the server", fake: &fakeONTAP{patchCode: http.StatusRequestTimeout}},
		{name: "job failed", fake: &fakeONTAP{jobFail: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.fake
			f.major, f.inUse = 13, "old-certpush"
			f.certs = []certRecord{{UUID: "old-certpush", Name: "certpush-20261001-000000", Type: "server", PublicCertificate: "x"}}
			if tc.there {
				f.certs = append(f.certs, certRecord{UUID: "earlier", Name: "certpush-20261101-000000", Type: "server", PublicCertificate: string(leaf)})
			}
			d := newFake(t, f, "")
			d.cfg.Cleanup = !tc.keepOld
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil {
				t.Fatal("no error")
			}
			if f.patchCode != 0 {
				var se *httpx.StatusError
				if !errors.As(err, &se) || se.Code != f.patchCode {
					t.Errorf("the HTTP status is lost: %v", err)
				}
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			want := []string(nil)
			if tc.removed {
				want = []string{"new-uuid-1"}
			}
			if !slices.Equal(f.deleted, want) {
				t.Errorf("deleted %v, want %v", f.deleted, want)
			}
			if strings.Contains(err.Error(), "removed again") != tc.removed {
				t.Errorf("the error says otherwise: %v", err)
			}
		})
	}
}
