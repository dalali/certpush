//go:build e2e

// End-to-end test against Let's Encrypt's real staging CA, with a real DNS
// provider (deSEC) answering the DNS-01 challenges. It runs only when
// DESEC_TOKEN is set; CI sets it from a repository secret, a token limited
// to the acme-test.thegreatawesome.com zone.
//
//	DESEC_TOKEN=... go test -tags e2e -run LEStaging -v ./legoflow
//
// CERTPUSH_E2E_LE_ZONE picks another zone on deSEC; the ACME account
// email is ci@ that zone. Each run asks for a new
// name under the zone, so runs never hit the duplicate certificate limit.
package legoflow

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/go-acme/lego/v4/lego"
)

func TestLEStaging(t *testing.T) {
	if os.Getenv("DESEC_TOKEN") == "" {
		if os.Getenv("CERTPUSH_E2E_LE_REQUIRE") != "" {
			t.Fatal("DESEC_TOKEN is required")
		}
		t.Skip("DESEC_TOKEN not set")
	}
	zone := os.Getenv("CERTPUSH_E2E_LE_ZONE")
	if zone == "" {
		zone = "acme-test.thegreatawesome.com"
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	domain := "ci-" + time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b) + "." + zone

	ctx := context.Background()
	dev := e2eUploader{newTLSDevice(t, false, domain)}
	o := Options{
		Email: "ci@" + zone, Domains: []string{domain}, DNSProvider: "desec", CADirURL: lego.LEDirectoryStaging,
		AcceptTOS: true, StateDir: t.TempDir(), Verify: true, VerifyTimeout: 30 * time.Second,
		// deSEC's servers can take about a minute to agree on a new record;
		// without the wait, Let's Encrypt's second validation place got
		// NXDOMAIN on the first run in CI (Dec 23).
		DNSPropagationWait: 75 * time.Second,
	}

	res, err := Run(ctx, dev, o)
	if err != nil || !res.Renewed {
		t.Fatalf("first run: %+v %v", res, err)
	}
	first, err := certpush.LeafFromPEM(res.Certificate.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.VerifyHostname(domain); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(first.Issuer.CommonName+first.Issuer.String(), "STAGING") {
		t.Fatalf("issuer %q is not Let's Encrypt staging", first.Issuer)
	}
	t.Logf("first run: %s; %s, issuer %s, valid until %s", res.Reason, domain, first.Issuer.CommonName, first.NotAfter.Format(time.RFC3339))

	// The real CA's renewal info (ARI) should say the new certificate is
	// not due yet.
	res, err = Run(ctx, dev, o)
	if err != nil || res.Renewed || !strings.Contains(res.Reason, "the CA suggests") {
		t.Fatalf("second run: want not due by the CA's renewal info, got %+v %v", res, err)
	}
	t.Logf("second run: %s", res.Reason)

	// A forced renewal replaces the certificate (ARI "replaces" field).
	o.Force = true
	res, err = Run(ctx, dev, o)
	if err != nil || !res.Renewed {
		t.Fatalf("forced run: %+v %v", res, err)
	}
	second, _ := certpush.LeafFromPEM(res.Certificate.CertPEM)
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("forced run: same certificate")
	}
	t.Logf("forced run: %s", res.Reason)
}
