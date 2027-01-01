package paloalto

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

var panTestSteps = []string{"import", "version", "config", "commit", "op"}

// Return a synthetic API reply by request phase. The fixture records only
// operation names, never the URL query, key header, or request payload.
// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
func panPhaseFixture(t *testing.T, model string, intercept func(*http.Request, string) (*http.Response, error, bool)) (*Device, *[]string) {
	t.Helper()
	var seen []string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		op := r.URL.Query().Get("type")
		if op == "import" {
			_, _ = io.Copy(io.Discard, r.Body)
		} else {
			if err := r.ParseForm(); err != nil {
				return nil, err
			}
			op = r.PostForm.Get("type")
		}
		seen = append(seen, op)
		if res, err, done := intercept(r, op); done {
			return res, err
		}
		body := `<response status="success"><result/></response>`
		switch op {
		case "import", "config":
		case "version":
			body = `<response status="success"><result><model>` + model + `</model></result></response>`
		case "commit":
			body = `<response status="success"><result><job>42</job></result></response>`
		case "op":
			if r.PostForm.Get("cmd") != "<show><jobs><id>42</id></jobs></show>" {
				t.Error("did not read the enqueued commit job")
			}
			body = `<response status="success"><result><job><id>42</id><type>Commit</type><status>FIN</status><result>OK</result></job></result></response>`
		default:
			t.Errorf("unexpected API phase: %q", op)
		}
		return panPhaseReply(http.StatusOK, body), nil
	})}
	d, err := New(Config{
		BaseURL: "https://fixture.example.test", APIKey: "fixture-api-key",
		CertName: "fixture-certificate", TLSProfile: "fixture-profile",
		Commit: true, CommitAdmin: "fixture-admin", HTTPClient: client,
		CommitTimeout: 5 * time.Second, pollEvery: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, &seen
}

func panPhaseReply(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
}

func TestPANOSCancellationAtRequestBoundaries(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for i, stop := range panTestSteps {
		t.Run(stop, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d, seen := panPhaseFixture(t, "Panorama", func(r *http.Request, phase string) (*http.Response, error, bool) {
				if phase != stop {
					return nil, nil, false
				}
				cancel()
				return nil, r.Context().Err(), true
			})
			err := d.Install(ctx, cert)
			if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) != (stop != "version") {
				t.Fatalf("phase %s did not preserve cancellation and outcome: %v", stop, err)
			}
			if want := panTestSteps[:i+1]; !slices.Equal(*seen, want) {
				t.Fatalf("got phases %v, want %v", *seen, want)
			}
		})
	}
}

func TestPANOSAuthorizationLostDuringRotation(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	for i := 1; i < len(panTestSteps); i++ {
		stop := panTestSteps[i]
		t.Run(stop, func(t *testing.T) {
			d, seen := panPhaseFixture(t, "PA-VM", func(_ *http.Request, phase string) (*http.Response, error, bool) {
				if phase != stop {
					return nil, nil, false
				}
				return panPhaseReply(http.StatusForbidden, `<response status="error" code="403"><msg><line>fixture authorization refused</line></msg></response>`), nil, true
			})
			err := d.Install(t.Context(), cert)
			var status *httpx.StatusError
			if !errors.As(err, &status) || status.Code != http.StatusForbidden || errors.Is(err, certpush.ErrOutcomeUnknown) != (stop == "op") || strings.Contains(err.Error(), "fixture-api-key") {
				t.Fatalf("want a safe authorization refusal, got %v", err)
			}
			if want := panTestSteps[:i+1]; !slices.Equal(*seen, want) {
				t.Fatalf("got phases %v, want %v", *seen, want)
			}
		})
	}
}

// A successful API response is not itself confirmation of a commit. The
// documented no-change result and a queued job are distinct alternatives.
// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
func TestPANOSCommitReceipt(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	for _, tc := range []struct {
		name, receipt         string
		wantUnknown, wantPoll bool
	}{
		{name: "missing job", receipt: "<result><msg><line>fixture queued</line></msg></result>", wantUnknown: true},
		{name: "nested queued ID", receipt: "<result><job>42<fixture/></job></result>", wantUnknown: true},
		{name: "nested no change", receipt: "<msg>There are no changes to commit<fixture/></msg>", wantUnknown: true},
		{name: "empty job", receipt: "<result><job> </job></result>", wantUnknown: true},
		{name: "zero job", receipt: "<result><job>0</job></result>", wantUnknown: true},
		{name: "nonnumeric job", receipt: "<result><job>fixture</job></result>", wantUnknown: true},
		{name: "multiple jobs", receipt: "<result><job>42</job><job>43</job></result>", wantUnknown: true},
		{name: "contradictory receipt", receipt: "<msg>There are no changes to commit.</msg><result><job>42</job></result>", wantUnknown: true},
		{name: "fixture text is not a no-op", receipt: "<msg>fixture: nothing to commit</msg>", wantUnknown: true},
		{name: "documented no changes", receipt: "<msg>There are no changes to commit.</msg>"},
		{name: "no changes without period", receipt: "<msg>There are no changes to commit</msg>"},
		{name: "no changes case and whitespace", receipt: "<msg>  THERE ARE NO CHANGES TO COMMIT.  </msg>"},
		{name: "contradictory variant", receipt: "<msg>there are no changes to commit</msg><result><job>42</job></result>", wantUnknown: true},
		{name: "qualified receipt", receipt: "<msg>There are no changes to commit for this admin.</msg>", wantUnknown: true},
		{name: "valid job", receipt: "<result><job>42</job></result>", wantPoll: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, seen := panPhaseFixture(t, "Panorama", func(_ *http.Request, phase string) (*http.Response, error, bool) {
				if phase != "commit" {
					return nil, nil, false
				}
				return panPhaseReply(http.StatusOK, `<response status="success" code="19">`+tc.receipt+`</response>`), nil, true
			})
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if tc.wantUnknown {
				if !errors.Is(err, certpush.ErrOutcomeUnknown) {
					t.Fatalf("want an unconfirmed commit, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			want := panTestSteps[:4]
			if tc.wantPoll {
				want = panTestSteps
			}
			if !slices.Equal(*seen, want) {
				t.Fatalf("unexpected request phases: %v, want %v", *seen, want)
			}
		})
	}
}

// A cut-off XML reply must not be treated as a successful API answer.
// The fixture deliberately returns partial XML, not a recorded response.
// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
func TestPANOSPartialReplyAtEachRequestBoundary(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	for i, stop := range panTestSteps {
		t.Run(stop, func(t *testing.T) {
			d, seen := panPhaseFixture(t, "Panorama", func(_ *http.Request, phase string) (*http.Response, error, bool) {
				if phase != stop {
					return nil, nil, false
				}
				return panPhaseReply(http.StatusOK, `<response status="success"><result>`), nil, true
			})
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != (stop != "version") || strings.Contains(err.Error(), "fixture-api-key") ||
				!slices.Equal(*seen, panTestSteps[:i+1]) {
				t.Fatalf("partial %s reply did not stop at that phase without replay (phases %v)", stop, *seen)
			}
		})
	}
}

func TestPANOSSlowRepliesAndRepeatedPendingPolls(t *testing.T) {
	leaf, key := testcert.SelfSigned(devtest.Domain)
	polls := 0
	d, seen := panPhaseFixture(t, "PA-VM", func(r *http.Request, phase string) (*http.Response, error, bool) {
		select {
		case <-time.After(8 * time.Millisecond):
		case <-r.Context().Done():
			return nil, r.Context().Err(), true
		}
		if phase != "op" {
			return nil, nil, false
		}
		polls++
		if polls <= 3 {
			return panPhaseReply(http.StatusOK, `<response status="success"><result><job><id>42</id><type>Commit</type><status>PEND</status></job></result></response>`), nil, true
		}
		return nil, nil, false
	})
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	want := append(slices.Clone(panTestSteps), "op", "op", "op")
	if polls != 4 || !slices.Equal(*seen, want) {
		t.Fatalf("want one commit and four polls, got %v", *seen)
	}
}
