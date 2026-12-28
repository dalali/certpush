package legoflow

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certificate"
)

func TestRunCancellationDuringDiscoveryKeepsFailureRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"probe", context.Canceled},
		{"renewal info", context.Canceled},
		{"renewal info after matching unrecorded issuance", context.Canceled},
		{"parent deadline", context.DeadlineExceeded},
		{"child probe only", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &fakeUploader{fakeDev: fakeDev{"ssh", "fixture.example.test:443"}}
			h := newHarness(t, func() []byte { return d.served })
			o := h.opts()
			st := newState(h.dir, d, o.Domains, o.CADirURL)
			leaf, pem := h.ca.issue(t, h.now.Add(-24*time.Hour), 90*24*time.Hour, o.Domains...)
			d.served = pem
			if err := st.saveInstalled(pem); err != nil {
				t.Fatal(err)
			}
			originalInstalled := pem
			if tc.name == "renewal info after matching unrecorded issuance" {
				leaf, pem = h.ca.issue(t, h.now, 90*24*time.Hour, o.Domains...)
				d.served = pem
				if err := st.saveIssued(pem); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.recordFailure(h.now.Add(-2*time.Hour), errors.New("fixture previous failure")); err != nil {
				t.Fatal(err)
			}
			name := st.path("failures", ".json")
			original, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			var ctx context.Context
			var cancel context.CancelFunc
			if tc.want == context.DeadlineExceeded {
				ctx, cancel = context.WithTimeout(t.Context(), 300*time.Millisecond)
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			reached := false
			servedChain = func(pctx context.Context, _, _ string) ([]*x509.Certificate, error) {
				switch tc.name {
				case "probe":
					reached = true
					cancel()
					return nil, pctx.Err()
				case "parent deadline":
					reached = true
					<-pctx.Done()
					return nil, pctx.Err()
				case "child probe only":
					reached = true
					return nil, context.DeadlineExceeded
				default:
					return []*x509.Certificate{leaf}, nil
				}
			}
			if tc.name == "renewal info" || tc.name == "renewal info after matching unrecorded issuance" {
				h.acme.ari = func(*x509.Certificate) (*certificate.RenewalInfoResponse, error) {
					reached = true
					cancel()
					return nil, ctx.Err()
				}
			}
			res, err := Run(ctx, d, o)
			if !reached || !errors.Is(err, tc.want) || res.Renewed || len(h.acme.orders) != 0 || d.installs != 0 {
				t.Fatalf("unexpected result during discovery: reached=%v, renewed=%v, error=%v", reached, res.Renewed, err)
			}
			got, readErr := os.ReadFile(name)
			if tc.want != nil && (readErr != nil || !bytes.Equal(original, got)) {
				t.Error("canceled run altered the failure record")
			}
			if tc.want != nil {
				got, err := os.ReadFile(st.path("certs", ".pem"))
				if err != nil || !bytes.Equal(got, originalInstalled) {
					t.Error("canceled run altered the installed certificate record")
				}
			}
			if tc.want == nil && !os.IsNotExist(readErr) {
				t.Error("live parent did not follow the normal offline no-op policy")
			}
		})
	}
}
