package imperva

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type uploadBoundaryTransport func(*http.Request) (*http.Response, error)

func (f uploadBoundaryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Simulate incomplete replies to the documented custom certificate upload.
// https://registry.terraform.io/providers/imperva/incapsula/latest/docs/resources/custom_certificate
func TestIncompleteUploadReplyDoesNotConfirmOrReplay(t *testing.T) {
	cfg := config()
	leaf, key := testcert.SelfSigned(cfg.Host)
	const accepted = `{"res":0}`
	for _, tc := range []struct {
		name string
		body io.Reader
	}{
		{"successful JSON followed by a read error", io.MultiReader(strings.NewReader(accepted), iotest.ErrReader(io.ErrUnexpectedEOF))},
		{"successful JSON in an oversized reply", strings.NewReader(accepted + strings.Repeat(" ", maxReply))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			d.client.Transport = uploadBoundaryTransport(func(r *http.Request) (*http.Response, error) {
				n++
				defer r.Body.Close()
				if r.Method != http.MethodPost || r.GetBody != nil {
					t.Error("expected one non-replayable POST")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(tc.body)}, nil
			})
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if n != 1 || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "invalid upload response") {
				t.Fatal("incomplete reply must not confirm the upload or trigger another request")
			}
		})
	}
}

func TestCanceledInFlightUploadPreservesUncertainty(t *testing.T) {
	cfg := config()
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned(cfg.Host)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	started, done := make(chan struct{}), make(chan error, 1)
	n := 0
	d.client.Transport = uploadBoundaryTransport(func(r *http.Request) (*http.Response, error) {
		n++
		defer r.Body.Close()
		if n != 1 {
			return nil, errors.New("unexpected repeated request")
		}
		close(started)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	go func() {
		done <- d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	}()
	select {
	case <-started:
		cancel()
	case <-done:
		t.Fatal("install finished before the transport received the upload")
	case <-ctx.Done():
		t.Fatal("upload never reached the transport")
	}
	select {
	case err := <-done:
		if n != 1 || !errors.Is(err, context.Canceled) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "cancelled") {
			t.Fatal("expected one request and an uncertain outcome wrapping cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled upload did not return")
	}
}
