package bigip

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// A canceled commit can lose its response at the same time. Make the
// ordering deterministic by allowing the synthetic commit to apply,
// then canceling the caller and returning EOF or an inconclusive status.
// The bounded readback is still made on a context independent of the caller.
func TestUnconfirmedCommitPreservesCancellationAndTransportCause(t *testing.T) {
	const transactionPath = "/mgmt/tm/transaction/1389812351"
	for _, tc := range []struct {
		name     string
		cancelAt string
		status   int
	}{
		{"EOF during commit", "commit", 0},
		{"EOF then cancellation during readback", "readback", 0},
		{"status during commit", "commit", http.StatusServiceUnavailable},
		{"EOF without cancellation", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := &fakeBIGIP{commitStatus: tc.status}
			srv := fake(t, f)
			defer srv.Close()
			base := srv.Client()
			client := *base
			client.Transport = workflowTransport(func(r *http.Request) (*http.Response, error) {
				resp, err := base.Transport.RoundTrip(r)
				if err != nil || r.URL.Path != transactionPath {
					return resp, err
				}
				switch r.Method {
				case http.MethodPatch:
					// Read the synthetic device response before canceling to
					// remove any timing dependency in net/http's body reader.
					body, readErr := io.ReadAll(resp.Body)
					resp.Body.Close()
					if readErr != nil {
						return nil, readErr
					}
					if tc.cancelAt == "commit" {
						cancel()
					}
					if tc.status == 0 {
						return nil, io.EOF
					}
					resp.Body = io.NopCloser(bytes.NewReader(body))
				case http.MethodGet:
					if tc.cancelAt == "readback" {
						cancel()
					}
				}
				return resp, nil
			})
			d, err := New(Config{
				BaseURL: srv.URL, Username: "admin", Password: "pw",
				Profile: "/Common/www-clientssl", Save: true, HTTPClient: &client,
			})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("www.example.test")
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			srv.Close() // wait for the fake before inspecting its state
			if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatal("lost confirmation must remain unconfirmed")
			}
			if errors.Is(err, context.Canceled) != (tc.cancelAt != "") {
				t.Error("caller cancellation classification not preserved")
			}
			if tc.status == 0 {
				if !errors.Is(err, io.EOF) {
					t.Error("commit transport cause not preserved")
				}
			} else {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status {
					t.Error("commit status cause not preserved")
				}
			}
			if f.validations != 1 || len(f.objects) != 2 || !slices.Equal(f.events, []string{"state 404"}) ||
				f.profile != nil || f.saved || len(f.removed) != 0 {
				t.Error("unconfirmed outcome must leave the single commit and readback, without further writes or cleanup")
			}
		})
	}
}
