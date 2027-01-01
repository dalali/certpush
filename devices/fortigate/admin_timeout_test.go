package fortigate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

func TestAdminGUIOnlyReconcilesFinalBindingTimeout(t *testing.T) {
	leaf, key := testcert.SelfSigned("fixture.example.test")
	oldLeaf, oldKey := testcert.SelfSigned("fixture.example.test")
	pair := func(cert, key []byte) tls.Certificate {
		t.Helper()
		p, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	next, old := pair(leaf, key), pair(oldLeaf, oldKey)
	const (
		upload  = "POST /api/v2/monitor/vpn-certificate/local/import"
		vpn     = "PUT /api/v2/cmdb/vpn.ssl/settings"
		admin   = "PUT /api/v2/cmdb/system/global"
		cleanup = "GET /api/v2/cmdb/vpn.certificate/local"
	)
	for _, tc := range []struct {
		name, refused                   string
		newLeaf, probe, cancel, success bool
		status                          int
		err                             error
	}{
		{name: "exact leaf", refused: admin, newLeaf: true, probe: true, success: true, err: os.ErrDeadlineExceeded},
		{name: "stale same-name leaf", refused: admin, probe: true, err: context.DeadlineExceeded},
		{name: "canceled parent", refused: admin, newLeaf: true, cancel: true, err: context.DeadlineExceeded},
		{name: "canceled operation", refused: admin, newLeaf: true, err: context.Canceled},
		{name: "HTTP refusal", refused: admin, newLeaf: true, status: http.StatusForbidden},
		{name: "FortiOS refusal", refused: admin, newLeaf: true, status: http.StatusOK},
		{name: "TLS trust failure", refused: admin, newLeaf: true, err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}},
		{name: "admin dial timed out before send", refused: admin, newLeaf: true, err: &net.OpError{Op: "dial", Err: context.DeadlineExceeded}},
		{name: "earlier import timeout", refused: upload, newLeaf: true, err: os.ErrDeadlineExceeded},
		{name: "earlier SSL VPN timeout", refused: vpn, newLeaf: true, err: os.ErrDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var changed atomic.Bool
			var probes atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				t.Error("unexpected HTTP traffic on served-leaf fixture")
				w.WriteHeader(http.StatusBadRequest)
			}))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				probes.Add(1)
				current := old
				if changed.Load() {
					current = next
				}
				return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{current}}, nil
			}}
			srv.StartTLS()
			defer srv.Close()
			var calls []string
			reply := func(status int, body string) (*http.Response, error) {
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			}
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				call := r.Method + " " + r.URL.Path
				calls = append(calls, call)
				if call == tc.refused {
					changed.Store(tc.newLeaf)
					if tc.cancel {
						cancel()
					}
					if tc.status != 0 {
						return reply(tc.status, `{"status":"error","error":-1,"message":"fixture private marker"}`)
					}
					return nil, tc.err
				}
				if call == cleanup {
					return reply(200, `{"results":[]}`)
				}
				return reply(200, `{"status":"success"}`)
			})}
			d, err := New(Config{BaseURL: srv.URL, Token: "fixture-token", AdminGUI: true, SSLVPN: true, Cleanup: true, HTTPClient: client, settle: 450 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			want := []string{upload}
			if tc.refused != upload {
				want = append(want, vpn)
			}
			if tc.refused == admin {
				want = append(want, admin)
			}
			if tc.success {
				want = append(want, cleanup)
			}
			if !slices.Equal(calls, want) || (probes.Load() > 0) != tc.probe || (err == nil) != tc.success {
				t.Fatalf("calls=%v, probes=%d, outcome=%v", calls, probes.Load(), err)
			}
			if !tc.success && tc.err != nil {
				var trust, gotTrust *tls.CertificateVerificationError
				if errors.As(tc.err, &trust) {
					if !errors.As(err, &gotTrust) || gotTrust == trust {
						t.Fatal("typed safe trust failure missing")
					}
				} else {
					var dial, gotDial *net.OpError
					if errors.As(tc.err, &dial) {
						if !errors.As(err, &gotDial) || gotDial.Op != dial.Op || !errors.Is(err, dial.Err) {
							t.Fatal("typed safe dial failure missing")
						}
					} else if !errors.Is(err, tc.err) {
						t.Fatalf("failure cause lost: %v", err)
					}
				}
			}
			if tc.probe && !tc.success && !strings.Contains(err.Error(), "new certificate") {
				t.Fatalf("stale leaf was not reported: %v", err)
			}
			if tc.status != 0 && strings.Contains(err.Error(), "fixture private marker") {
				t.Fatalf("unsafe refusal: %v", err)
			}
			if tc.status == http.StatusForbidden {
				var status *httpx.StatusError
				if !errors.As(err, &status) || status.Code != tc.status {
					t.Fatalf("HTTP refusal lost: %v", err)
				}
			}
		})
	}
}
