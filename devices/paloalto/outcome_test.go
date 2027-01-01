package paloalto

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/testcert"
)

// Synthetic responses exercise the mutation receipt and explicit refusal
// contract without relying on device responses or live appliance software.
// https://docs.paloaltonetworks.com/ngfw/api/getting-started/pan-os-xml-api-error-codes
func TestPANOSMutationOutcomes(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for _, phase := range []string{"import", "config", "commit"} {
		for _, tc := range []struct {
			name    string
			code    int
			body    string
			cause   error
			unknown bool
		}{
			{"transport lost", 0, "", io.ErrUnexpectedEOF, true},
			{"gateway failure", 502, "", nil, true},
			{"server failure", 500, `<response status="error" code="16"/>`, nil, true},
			{"contradictory HTTP refusal", 403, `<response status="success"/>`, nil, true},
			{"forbidden", 403, `<response status="error" code="403"/>`, nil, false},
			{"explicit XML refusal", 200, `<response status="error" code="16"/>`, nil, false},
			{"XML internal error", 200, `<response status="error" code="2"/>`, nil, true},
			{"contradictory success", 200, `<response status="success" code="403"/>`, nil, true},
			{"contradictory failure", 200, `<response status="error" code="19"/>`, nil, true},
			{"namespaced status", 200, `<response xmlns:f="urn:fixture" status="success" f:status="error"/>`, nil, true},
			{"missing status", 200, `<response/>`, nil, true},
			{"duplicate status", 200, `<response status="error" status="success"/>`, nil, true},
			{"duplicate result", 200, `<response status="success"><result/><result/></response>`, nil, true},
			{"wrong root", 200, `<fixture status="success"/>`, nil, true},
			{"trailing response", 200, `<response status="success"/><response status="error"/>`, nil, true},
			{"cut off", 200, `<response status="success">`, nil, true},
		} {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				d, seen := panPhaseFixture(t, "Panorama", func(_ *http.Request, op string) (*http.Response, error, bool) {
					if op != phase {
						return nil, nil, false
					}
					if tc.cause != nil {
						return nil, tc.cause, true
					}
					return panPhaseReply(tc.code, tc.body), nil, true
				})
				err := d.Install(t.Context(), cert)
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
					t.Fatalf("want unknown=%v, got %v", tc.unknown, err)
				}
				if tc.cause != nil && !errors.Is(err, tc.cause) {
					t.Fatal("transport cause lost")
				}
				want := panTestSteps[:slices.Index(panTestSteps, phase)+1]
				if !slices.Equal(*seen, want) {
					t.Fatalf("got %v, want %v", *seen, want)
				}
				if strings.Contains(err.Error(), tc.body) && tc.body != "" {
					t.Fatal("raw response in diagnostic")
				}
			})
		}
	}
}

func TestPANOSMutationsDoNotFollowRedirects(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	for _, phase := range []string{"import", "config", "commit"} {
		for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(phase+"/"+http.StatusText(code), func(t *testing.T) {
				d, seen := panPhaseFixture(t, "PA-VM", func(_ *http.Request, op string) (*http.Response, error, bool) {
					if op != phase {
						return nil, nil, false
					}
					res := panPhaseReply(code, "")
					res.Header.Set("Location", "/redirected")
					return res, nil, true
				})
				err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) {
					t.Fatalf("need definite unfollowed redirect, got %v", err)
				}
				want := panTestSteps[:slices.Index(panTestSteps, phase)+1]
				if !slices.Equal(*seen, want) {
					t.Fatalf("mutation replayed: %v", *seen)
				}
			})
		}
	}
}

func TestPANOSOversizedReceipt(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	d, seen := panPhaseFixture(t, "PA-VM", func(_ *http.Request, op string) (*http.Response, error, bool) {
		if op != "import" {
			return nil, nil, false
		}
		// Complete XML prefix must not be accepted when more bytes follow
		// the read cap, even when the additional bytes are whitespace.
		return panPhaseReply(200, `<response status="success"/>`+strings.Repeat(" ", 8<<20)), nil, true
	})
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); !errors.Is(err, certpush.ErrOutcomeUnknown) || !slices.Equal(*seen, []string{"import"}) {
		t.Fatalf("oversized import receipt: %v; requests %v", err, *seen)
	}
}

func TestPANOSPreCanceledMutationNotSent(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	d, seen := panPhaseFixture(t, "PA-VM", func(_ *http.Request, _ string) (*http.Response, error, bool) {
		t.Fatal("request sent after cancellation")
		return nil, nil, true
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) || len(*seen) != 0 {
		t.Fatalf("pre-canceled install: %v, phases %v", err, *seen)
	}
}

// A job response must identify the enqueued job and an unambiguous terminal
// status. Only the documented status read is used after the commit.
// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
func TestPANOSPollOutcomeEvidence(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	for _, tc := range []struct {
		name, job        string
		unknown, success bool
	}{
		{"exact success", `<job><id>42</id><type>Commit</type><status>FIN</status><result>OK</result></job>`, false, true},
		{"exact failure", `<job><id>42</id><type>Commit</type><status>FIN</status><result>FAIL</result></job>`, false, false},
		{"wrong identity", `<job><id>43</id><type>Commit</type><status>FIN</status><result>OK</result></job>`, true, false},
		{"nested identity", `<job><id>42<fixture/></id><type>Commit</type><status>FIN</status><result>OK</result></job>`, true, false},
		{"nested status", `<job><id>42</id><type>Commit</type><status>FIN<fixture/></status><result>OK</result></job>`, true, false},
		{"nested outcome", `<job><id>42</id><type>Commit</type><status>FIN</status><result>OK<fixture/></result></job>`, true, false},
		{"namespaced identity", `<job><id xmlns="urn:fixture">42</id><type>Commit</type><status>FIN</status><result>OK</result></job>`, true, false},
		{"namespaced job", `<j:job xmlns:j="urn:fixture"><id>42</id><type>Commit</type><status>FIN</status><result>OK</result></j:job>`, true, false},
		{"missing identity", `<job><type>Commit</type><status>FIN</status><result>OK</result></job>`, true, false},
		{"duplicate identity", `<job><id>42</id><id>42</id><type>Commit</type><status>FIN</status><result>OK</result></job>`, true, false},
		{"wrong type", `<job><id>42</id><type>Validate</type><status>FIN</status><result>OK</result></job>`, true, false},
		{"duplicate status", `<job><id>42</id><type>Commit</type><status>ACT</status><status>FIN</status><result>OK</result></job>`, true, false},
		{"duplicate outcome", `<job><id>42</id><type>Commit</type><status>FIN</status><result>FAIL</result><result>OK</result></job>`, true, false},
		{"missing outcome", `<job><id>42</id><type>Commit</type><status>FIN</status></job>`, true, false},
		{"unrecognized outcome", `<job><id>42</id><type>Commit</type><status>FIN</status><result>fixture-private-text</result></job>`, true, false},
		{"multiple jobs", `<job><id>42</id><type>Commit</type><status>FIN</status><result>OK</result></job><job><id>43</id></job>`, true, false},
		{"empty list", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, seen := panPhaseFixture(t, "PA-VM", func(_ *http.Request, op string) (*http.Response, error, bool) {
				if op != "op" {
					return nil, nil, false
				}
				return panPhaseReply(200, `<response status="success"><result>`+tc.job+`</result></response>`), nil, true
			})
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || (err != nil && strings.Contains(err.Error(), "fixture-private-text")) {
				t.Fatalf("unexpected disposition: %v", err)
			}
			if !slices.Equal(*seen, panTestSteps) {
				t.Fatalf("unexpected phases: %v", *seen)
			}
		})
	}
}

func TestPANOSInvalidPlatformStopsProfileWrite(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	for _, model := range []string{
		"", "<model/>", "<model>fixture-private-model</model>",
		"<model>Panorama</model><model>PA-VM</model>",
		"<model>PA-VM<fixture/></model>",
		`<model xmlns="urn:fixture">PA-VM</model>`,
	} {
		d, seen := panPhaseFixture(t, "", func(_ *http.Request, op string) (*http.Response, error, bool) {
			if op != "version" {
				return nil, nil, false
			}
			return panPhaseReply(200, `<response status="success"><result>`+model+`</result></response>`), nil, true
		})
		err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), "fixture-private-model") || !slices.Equal(*seen, panTestSteps[:2]) {
			t.Fatalf("invalid platform did not stop before profile write: %v, phases %v", err, *seen)
		}
	}
}
