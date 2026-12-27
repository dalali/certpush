package paloalto

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/httpx"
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

// The first completed job reply can be lost while management restarts.
// Keep polling the same job; never retransmit the commit or the key.
// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
func TestPANOSKeyTypeSwitchAfterLostJobReply(t *testing.T) {
	var trace strings.Builder
	e := devtest.Start(t, "paloalto", fakedev.Options{Log: &trace})
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	armed, dropped := false, false
	client := httpx.Client(cfg.Insecure)
	base := client.Transport
	client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(r)
		if err != nil || !armed || dropped {
			return resp, err
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if bytes.Contains(body, []byte("<status>FIN</status>")) {
			dropped = true
			return nil, io.ErrUnexpectedEOF
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp, nil
	})
	cfg.HTTPClient = client
	cfg.pollEvery = time.Millisecond
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	first := issuedForProfileTest(true)
	if err := d.Install(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, first)
	next := issuedForProfileTest(false)
	armed = true
	if err := d.Install(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	devtest.Serves(t, d, next)
	e.Close()
	log := trace.String()
	if !dropped || strings.Count(log, "POST /api/ type=import") != 2 ||
		strings.Count(log, "POST /api/ type=commit") != 2 {
		t.Fatal("job reply was not lost, or the provider replayed an import or commit")
	}
}

// PAN-OS replaces the named object instead of sweeping old objects.
// Check that a separate profile retains its binding across renewals.
// https://docs.paloaltonetworks.com/ngfw/administration/certificate-management/configure-ssl-tls-service-profile
func TestPANOSStableReplacementLeavesOtherProfile(t *testing.T) {
	var trace strings.Builder
	e := devtest.Start(t, "paloalto", fakedev.Options{Log: &trace})
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.pollEvery = time.Millisecond
	otherCfg := cfg
	otherCfg.CertName, otherCfg.TLSProfile = "fixture-unrelated-cert", "fixture-unrelated-profile"
	other, err := New(otherCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Install(t.Context(), issuedForProfileTest(false)); err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, rsa := range []bool{true, false, true} {
		c := issuedForProfileTest(rsa)
		if err := d.Install(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		devtest.Serves(t, d, c)
		q := url.Values{"type": {"config"}, "action": {"get"},
			"xpath": {"/config/shared/ssl-tls-service-profile/entry[@name='fixture-unrelated-profile']"}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, cfg.BaseURL+"/api/", strings.NewReader(q.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-PAN-KEY", cfg.APIKey)
		data, err := httpx.Do(d.client, req)
		var got struct {
			Certificate string `xml:"result>entry>certificate"`
		}
		if err != nil || xml.Unmarshal(data, &got) != nil || got.Certificate != otherCfg.CertName {
			t.Fatal("renewal changed the unrelated profile binding")
		}
	}
	e.Close()
	if strings.Contains(trace.String(), "action=delete") {
		t.Fatal("stable replacement attempted a deletion")
	}
}
