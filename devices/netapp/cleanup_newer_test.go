package netapp

import (
	"context"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// A certificate with the same prefix but a later timestamp than the one just
// installed (another certpush host ran later) must survive Cleanup.
func TestCleanupKeepsNewerCertificates(t *testing.T) {
	f := &fakeONTAP{major: 15, inUse: "old", certs: []certRecord{
		{UUID: "old", Name: "certpush-20261101-000000", Type: "server"},
		{UUID: "newer", Name: "certpush-20270201-000000", Type: "server"},
	}}
	d := newFake(t, f, "") // the clock says 2027-01-01, so the new one is certpush-20270101-020304
	leaf, key := testcert.SelfSigned("cluster.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "old" {
		t.Fatalf("deleted %v, want only the older certificate", f.deleted)
	}
}
