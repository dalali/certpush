package netscaler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestInstallStopsAtNITROFailure(t *testing.T) {
	leaf, key := testcert.SelfSigned("web.example.test")
	ca, _ := testcert.SelfSigned("ca.example.test")
	for _, tt := range []struct {
		name, uri, stage string
		existing         bool
		hit              int
	}{
		{"leaf upload", "/systemfile", "upload certificate file", false, 1},
		{"key upload", "/systemfile", "upload key file", false, 2},
		{"lookup", "/sslcertkey/web", "look up server pair", false, 1},
		{"create", "/sslcertkey", "create web", false, 1},
		{"update", "/sslcertkey?action=update", "update web", true, 1},
		{"intermediate lookup", "/sslcertkey/" + icName(ca), "chain is not: look up", true, 1},
		{"intermediate upload", "/systemfile", "chain is not: upload", true, 3},
		{"intermediate add", "/sslcertkey", "chain is not: add", true, 1},
		{"unlink", "/sslcertkey?action=unlink", "chain is not: unlink", true, 1},
		{"link", "/sslcertkey?action=link", "chain is not: link", true, 1},
		{"save", "/nsconfig?action=save", "save configuration", true, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var existing map[string]map[string]string
			if tt.existing {
				existing = map[string]map[string]string{"web": {"cert": "old.crt", "key": "old.key", "linkcertkeyname": "prior-issuer"}}
			}
			base, _ := fake(t, existing)
			var hits, deletions atomic.Int32
			var later atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if hits.Load() >= int32(tt.hit) {
					if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/nitro/v1/config/systemfile/") {
						// Only the separately verified primary-refusal policy
						// may remove these files.
						deletions.Add(1)
						base.Config.Handler.ServeHTTP(w, r)
						return
					}
					later.Store(true)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				if r.URL.RequestURI() == "/nitro/v1/config"+tt.uri && hits.Add(1) == int32(tt.hit) {
					// NetScaler base errors lists NSERR_ACCES as 269. The text below is synthetic.
					// https://developer-docs.netscaler.com/us/en/adc-nitro-api/12-1/error-messages/base-errors.html
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]any{"errorcode": 269, "message": "fixture refusal", "severity": "ERROR"})
					return
				}
				base.Config.Handler.ServeHTTP(w, r)
			}))
			defer srv.Close()
			dev, err := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Save: true, HTTPClient: srv.Client(), nonce: fixedNonce})
			if err != nil {
				t.Fatal(err)
			}
			err = dev.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key, ChainPEM: ca})
			// Every failure after the primary change has an unknown
			// whole-install outcome. A failed staging receipt establishes no
			// exclusive ownership of the named file.
			postPair := strings.Contains(tt.stage, "chain is not") || tt.name == "save"
			if err == nil || !strings.Contains(err.Error(), tt.stage) || strings.Contains(err.Error(), "fixture refusal") || errors.Is(err, certpush.ErrOutcomeUnknown) != postPair || hits.Load() != int32(tt.hit) || later.Load() {
				t.Fatalf("wrong failure boundary: %v, hits %d, extra request %v", err, hits.Load(), later.Load())
			}
			wantDeletes := int32(0)
			if tt.name == "create" || tt.name == "update" {
				wantDeletes = 2
			}
			if deletions.Load() != wantDeletes {
				t.Fatalf("unexpected cleanup: got %d want %d", deletions.Load(), wantDeletes)
			}
		})
	}
}
