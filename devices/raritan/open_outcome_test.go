package raritan

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

// A change whose answer was lost may have worked, and the error has to show
// that: a dropped connection, a timeout or a cancel is still visible in it,
// for the upload and for the activation. An answer that refuses the change
// has none of these.
func TestLostAnswerIsNotARefusal(t *testing.T) {
	// The timeout/cancel modes must not race a default empty HTTP 200
	// response emitted by net/http when the handler returns.
	hang := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done(); panic(http.ErrAbortHandler) }
	drop := func(w http.ResponseWriter, _ *http.Request) {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = conn.Close()
		}
	}
	cut := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "500")
		_, _ = w.Write([]byte(`{"id":1,`))
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}
	timedOut := func(err error) bool {
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout()
	}
	cancelled := func(err error) bool { return errors.Is(err, context.Canceled) }
	for name, c := range map[string]struct {
		answer  http.HandlerFunc
		timeout time.Duration
		cancel  bool
		want    func(error) bool
	}{
		"dropped":   {answer: drop, want: httpx.ConnectionDropped},
		"cut off":   {answer: cut, want: httpx.ConnectionDropped},
		"timed out": {answer: hang, timeout: 200 * time.Millisecond, want: timedOut},
		"cancelled": {answer: hang, cancel: true, want: cancelled},
		"refused": {
			answer: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) },
			want: func(err error) bool {
				return err != nil && !httpx.ConnectionDropped(err) && !timedOut(err) && !cancelled(err)
			},
		},
	} {
		for step, lost := range map[string]string{"upload": uploadPath, "activation": "/server_ssl_cert"} {
			t.Run(step+" "+name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				leaf, key := testcert.SelfSigned("pdu.example.test")
				s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Only once the body is read does the server see that a
					// client left.
					_, _ = io.Copy(io.Discard, r.Body)
					switch r.URL.Path {
					case lost:
						if c.cancel {
							cancel()
						}
						c.answer(w, r)
					case uploadPath:
						_, _ = w.Write([]byte("0"))
					default:
						_, _ = w.Write(leaf)
					}
				}))
				defer s.Close()
				ca := filepath.Join(t.TempDir(), "trust.pem")
				if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
					t.Fatal(err)
				}
				d, err := New(Config{BaseURL: s.URL, Username: "test-admin", Password: "test-password", CAFile: ca})
				if err != nil {
					t.Fatal(err)
				}
				d.settle = 100 * time.Millisecond
				if c.timeout > 0 {
					d.http.Timeout = c.timeout
				}
				if err := d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key}); !c.want(err) || errors.Is(err, certpush.ErrOutcomeUnknown) != (name != "refused") {
					t.Fatalf("got %v (%T)", err, err)
				}
			})
		}
	}
}
