package onepanel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The API guide documents authorization failures:
// https://1panel.pro/docs/v2/dev_manual/api_manual/
func TestInstallStopsWhenWebsiteSettingsCannotBeReadSafely(t *testing.T) {
	const marker = "fixture-response-marker"
	for _, tc := range []struct {
		name, reply, want string
		status            int
		cancel            bool
	}{
		{name: "unauthorized", status: http.StatusUnauthorized, reply: marker, want: "HTTP 401"},
		{name: "canceled", cancel: true, want: "read website HTTPS settings"},
		{name: "missing settings", reply: `{"code":200,"data":null}`, want: "invalid API response data"},
		{name: "body over limit", reply: strings.Repeat("x", 1<<20+1), want: "could not read the API response"},
		{name: "unspecified redirect ownership", reply: strings.Replace(currentHTTPS, `,"redirectPortManaged":true`, "", 1), want: "cannot preserve the website redirect"},
		{name: "invalid managed port", reply: strings.Replace(currentHTTPS, `"siteRedirectPort":8443`, `"siteRedirectPort":65536`, 1), want: "invalid website redirect port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			release := make(chan struct{})
			var reads atomic.Int32
			d := fakeDevice(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v2/websites/37/https" {
					t.Error("unexpected request after website settings failure")
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				reads.Add(1)
				if tc.cancel {
					cancel()
					select {
					case <-release:
					case <-time.After(10 * time.Second):
						t.Error("client did not return on cancellation")
					}
					return
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = io.WriteString(w, tc.reply)
			})
			err := d.Install(ctx, fixturePEM())
			close(release)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), fixtureKey) {
				t.Error("expected a useful error without fixture response or credential text")
			}
			if tc.cancel && !errors.Is(err, context.Canceled) {
				t.Error("read did not preserve context cancellation")
			}
			if n := reads.Load(); n != 1 {
				t.Errorf("website settings reads = %d, want 1", n)
			}
		})
	}
}
