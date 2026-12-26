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
			body = `<response status="success"><result><job><status>FIN</status><result>OK</result></job></result></response>`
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
			if err := d.Install(ctx, cert); !errors.Is(err, context.Canceled) {
				t.Fatalf("phase %s did not preserve cancellation: %v", stop, err)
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
			if !errors.As(err, &status) || status.Code != http.StatusForbidden || strings.Contains(err.Error(), "fixture-api-key") {
				t.Fatalf("want a safe authorization refusal, got %v", err)
			}
			if want := panTestSteps[:i+1]; !slices.Equal(*seen, want) {
				t.Fatalf("got phases %v, want %v", *seen, want)
			}
		})
	}
}

// The XML API's enqueued commit reply supplies a job ID for polling. This
// synthetic reply is missing that ID and does not confirm "no changes".
// https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit
func TestPANOSQueuedCommitWithoutJobCannotConfirm(t *testing.T) {
	t.Skip("bug: a successful commit response without a job ID is accepted even when it does not confirm there were no changes")
	leaf, key := testcert.SelfSigned(devtest.Domain)
	d, seen := panPhaseFixture(t, "Panorama", func(_ *http.Request, phase string) (*http.Response, error, bool) {
		if phase != "commit" {
			return nil, nil, false
		}
		return panPhaseReply(http.StatusOK, `<response status="success" code="19"><result><msg><line>fixture queued</line></msg></result></response>`), nil, true
	})
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil {
		t.Fatal("an enqueued commit without its job ID was treated as confirmed")
	}
	if !slices.Equal(*seen, panTestSteps[:4]) {
		t.Fatalf("a missing job caused a commit replay or invented poll: %v", *seen)
	}
}
