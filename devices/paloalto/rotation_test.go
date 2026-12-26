package paloalto

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
)

func issuedForProfileTest(rsa bool) certpush.Certificate {
	leaf, chain, key := testcert.Issued(rsa, devtest.Domain)
	return certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}
}

// PAN-OS references one certificate in an SSL/TLS service profile and uses
// a job to commit the candidate configuration. Exercise both profile
// variants while the fixture restarts management before the terminal poll.
// https://docs.paloaltonetworks.com/ngfw/administration/certificate-management/configure-ssl-tls-service-profile
// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
func TestServiceProfileKeyTypeChangesDuringRestart(t *testing.T) {
	for _, variant := range []string{"firewall", "panorama"} {
		t.Run(variant, func(t *testing.T) {
			var trace strings.Builder
			e := devtest.Start(t, "paloalto", fakedev.Options{
				Variant: variant, JobTime: 80 * time.Millisecond, RestartTime: 60 * time.Millisecond, Log: &trace,
			})
			d := fromEnv(t)
			first := issuedForProfileTest(true)
			ec := issuedForProfileTest(false)
			ec.ChainPEM = nil
			back := issuedForProfileTest(true)
			for i, next := range []certpush.Certificate{first, first, ec, back} {
				if i == 2 {
					if err := e.SetFaults("restart-early"); err != nil {
						t.Fatal(err)
					}
				}
				if err := devtest.Install(d, next); err != nil {
					t.Fatalf("rotation %d did not finish its commit job: %v", i, err)
				}
				wantCount := 1
				if len(next.ChainPEM) != 0 {
					wantCount++
				}
				if count := devtest.Serves(t, d, next); count != wantCount {
					t.Fatalf("rotation %d served %d certificates, want %d", i, count, wantCount)
				}
				if wantCount == 2 {
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					got, err := certpush.ServedChain(ctx, d.Address(), devtest.Domain)
					cancel()
					want, parseErr := certpush.LeafFromPEM(next.ChainPEM)
					if err != nil || parseErr != nil || len(got) != 2 || !got[1].Equal(want) {
						t.Fatalf("rotation %d served a different intermediate", i)
					}
				}
			}
			e.Close()
			if n := strings.Count(trace.String(), "POST /api/ type=commit"); n != 4 {
				t.Fatalf("sent %d commits for four installs", n)
			}
		})
	}
}
