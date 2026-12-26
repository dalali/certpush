package netapp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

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
		deleted bool // a delete was sent
		removed bool // and the error says that it's gone
	}{
		{name: "not authorized", fake: &fakeONTAP{patchCode: 403}, deleted: true, removed: true},
		{name: "not authorized, the delete's job can't be read", fake: &fakeONTAP{patchCode: 403, deleteJob: true, jobHidden: true}, deleted: true, removed: true},
		{name: "not authorized, the delete is accepted but not done", fake: &fakeONTAP{patchCode: 403, deleteJob: true, jobHidden: true, keepsDeleted: true}, deleted: true},
		{name: "not authorized, post-delete reply omits the collection", fake: &fakeONTAP{patchCode: 403, afterDeleteList: "{}"}, deleted: true},
		{name: "not authorized, post-delete reply has a next page", fake: &fakeONTAP{patchCode: 403, afterDeleteList: "{\"records\":[],\"num_records\":0,\"_links\":{\"next\":{\"href\":\"/api/security/certificates?start=next\"}}}"}, deleted: true},
		{name: "not authorized, post-delete reply count doesn't match", fake: &fakeONTAP{patchCode: 403, afterDeleteList: "{\"records\":[],\"num_records\":1}"}, deleted: true},
		{name: "not authorized, post-delete reply has no UUID", fake: &fakeONTAP{patchCode: 403, afterDeleteList: "{\"records\":[{\"name\":\"example\"}],\"num_records\":1}"}, deleted: true},
		{name: "not authorized, cleanup off", fake: &fakeONTAP{patchCode: 403}, keepOld: true},
		{name: "not authorized, installed before", fake: &fakeONTAP{patchCode: 403}, there: true},
		{name: "not authorized, and the one in use isn't shown", fake: &fakeONTAP{patchCode: 403, hideWeb: true}},
		{name: "403 with another ONTAP error", fake: &fakeONTAP{patchCode: 403, patchBody: `{"error":{"message":"fake: other","code":"3"}}`}},
		{name: "403 not from ONTAP", fake: &fakeONTAP{patchCode: 403, patchBody: "<html>fake proxy</html>"}},
		{name: "error 6 with another status", fake: &fakeONTAP{patchCode: 400}},
		{name: "conflict", fake: &fakeONTAP{patchCode: 409, patchBody: `{"error":{"message":"fake: busy","code":"4"}}`}},
		{name: "server error", fake: &fakeONTAP{patchCode: 503}},
		{name: "accepted, and only reading isn't authorized", fake: &fakeONTAP{lostSwitch: 300 * time.Millisecond}},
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
			d.cfg.JobTimeout = 300 * time.Millisecond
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
			if tc.deleted {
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
