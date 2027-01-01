package raritan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type readbackTestTransport func(*http.Request) (*http.Response, error)

func (f readbackTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Test an interrupted readback between the documented staging and activation steps.
// https://help.servertech.com/json-rpc/4.3.14/md_python-json-rpc.html#certificate-upload-and-installation
func TestIncompletePendingReadbackDoesNotActivate(t *testing.T) {
	leaf, key := testcert.SelfSigned("pdu.example.test")
	for _, tc := range []struct {
		name   string
		cancel bool
		want   error
	}{
		{"valid leaf followed by a read error", false, io.ErrUnexpectedEOF},
		{"cancellation after readback starts", true, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			started := make(chan struct{})
			finished := make(chan error, 1)
			var calls []string
			d, err := New(Config{BaseURL: "https://pdu.example.test", Username: "fixture-user", Password: "fixture-password"})
			if err != nil {
				t.Fatal(err)
			}
			d.http.Transport = readbackTestTransport(func(r *http.Request) (*http.Response, error) {
				calls = append(calls, r.Method+" "+r.URL.RequestURI())
				if r.Body != nil {
					defer r.Body.Close()
				}
				switch r.URL.RequestURI() {
				case uploadPath:
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("0"))}, nil
				case pendingPath:
					if tc.cancel {
						select {
						case <-started:
							return nil, errors.New("unexpected repeated readback")
						default:
							close(started)
						}
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					body := io.MultiReader(bytes.NewReader(leaf), iotest.ErrReader(io.ErrUnexpectedEOF))
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
				default:
					return nil, errors.New("unexpected request during incomplete readback")
				}
			})
			go func() {
				finished <- d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			}()
			if tc.cancel {
				select {
				case <-started:
					cancel()
				case <-finished:
					t.Fatal("install stopped before attempting pending readback")
				case <-ctx.Done():
					t.Fatal("pending readback did not start")
				}
			}
			select {
			case err := <-finished:
				if !errors.Is(err, tc.want) || !errors.Is(err, certpush.ErrOutcomeUnknown) {
					t.Fatal("expected the readback failure to retain its cause")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("install did not stop after incomplete readback")
			}
			if !slices.Equal(calls, []string{"POST " + uploadPath, "GET " + pendingPath}) {
				t.Fatal("incomplete readback must not activate, clear or retry the pending certificate")
			}
		})
	}
}
